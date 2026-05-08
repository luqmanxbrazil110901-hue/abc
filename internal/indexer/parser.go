package indexer

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"phishing-detector/internal/clickhouse"
	"phishing-detector/internal/rpc"
)

func parseTransfer(l rpc.Log, decimals uint8, blockTime time.Time) (clickhouse.Transfer, error) {
	if len(l.Topics) < 3 || l.Removed {
		return clickhouse.Transfer{}, fmt.Errorf("skip")
	}

	blockNum, err := rpc.HexToUint64(l.BlockNumber)
	if err != nil {
		return clickhouse.Transfer{}, err
	}
	logIdx, _ := strconv.ParseUint(strings.TrimPrefix(l.LogIndex, "0x"), 16, 32)

	fromAddr := topicToAddr(l.Topics[1])
	toAddr := topicToAddr(l.Topics[2])

	// value is the full 32-byte data field
	valueHex := strings.TrimPrefix(l.Data, "0x")
	if valueHex == "" || valueHex == "0" {
		valueHex = "0"
	}
	valueBig := new(big.Int)
	valueBig.SetString(valueHex, 16)

	return clickhouse.Transfer{
		BlockNumber: blockNum,
		BlockTime:   blockTime,
		TxHash:      strings.ToLower(l.TransactionHash),
		LogIndex:    uint32(logIdx),
		Contract:    strings.ToLower(l.Address),
		FromAddr:    fromAddr,
		ToAddr:      toAddr,
		ValueRaw:    fmt.Sprintf("0x%x", valueBig),
		ValueF64:    normalise(valueBig, decimals),
	}, nil
}

// topicToAddr extracts the last 20 bytes of a padded 32-byte topic as a checksumless hex address.
func topicToAddr(topic string) string {
	topic = strings.TrimPrefix(topic, "0x")
	if len(topic) >= 40 {
		return "0x" + strings.ToLower(topic[len(topic)-40:])
	}
	return "0x" + strings.ToLower(topic)
}

func normalise(v *big.Int, decimals uint8) float64 {
	if v.Sign() == 0 {
		return 0
	}
	f, _ := new(big.Float).SetInt(v).Float64()
	return f / math.Pow10(int(decimals))
}
