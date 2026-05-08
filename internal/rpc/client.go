package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// TransferTopic is keccak256("Transfer(address,address,uint256)")
const TransferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

const decimalsSelector = "0x313ce567"

type Client struct {
	endpoint string
	http     *http.Client
	idGen    atomic.Uint64
}

func New(endpoint string) *Client {
	return &Client{
		endpoint: endpoint,
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
	ID      uint64 `json:"id"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", Method: method, Params: params, ID: c.idGen.Add(1)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var r rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return err
	}
	if r.Error != nil {
		return fmt.Errorf("rpc %s [%d]: %s", method, r.Error.Code, r.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

func (c *Client) BlockNumber(ctx context.Context) (uint64, error) {
	var hex string
	if err := c.call(ctx, "eth_blockNumber", []any{}, &hex); err != nil {
		return 0, err
	}
	return HexToUint64(hex)
}

func (c *Client) BlockTimestamp(ctx context.Context, num uint64) (time.Time, error) {
	var header struct {
		Timestamp string `json:"timestamp"`
	}
	if err := c.call(ctx, "eth_getBlockByNumber", []any{fmt.Sprintf("0x%x", num), false}, &header); err != nil {
		return time.Time{}, err
	}
	ts, err := HexToUint64(header.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(int64(ts), 0), nil
}

type filterQuery struct {
	FromBlock string     `json:"fromBlock"`
	ToBlock   string     `json:"toBlock"`
	Address   []string   `json:"address,omitempty"`
	Topics    [][]string `json:"topics"`
}

func (c *Client) GetLogs(ctx context.Context, from, to uint64, addresses []string) ([]Log, error) {
	var logs []Log
	err := c.call(ctx, "eth_getLogs", []any{filterQuery{
		FromBlock: fmt.Sprintf("0x%x", from),
		ToBlock:   fmt.Sprintf("0x%x", to),
		Address:   addresses,
		Topics:    [][]string{{TransferTopic}},
	}}, &logs)
	return logs, err
}

// TokenDecimals fetches ERC-20 decimals via eth_call. Returns 18 on any failure.
func (c *Client) TokenDecimals(ctx context.Context, contract string) (uint8, error) {
	var result string
	err := c.call(ctx, "eth_call", []any{
		map[string]string{"to": contract, "data": decimalsSelector},
		"latest",
	}, &result)
	if err != nil || len(result) < 3 {
		return 18, nil
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(result, "0x"), 16, 16)
	if err != nil || n > 77 {
		return 18, nil
	}
	return uint8(n), nil
}

func HexToUint64(s string) (uint64, error) {
	s = strings.TrimPrefix(s, "0x")
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, 16, 64)
}

func HexToBigInt(s string) *big.Int {
	n := new(big.Int)
	n.SetString(strings.TrimPrefix(s, "0x"), 16)
	return n
}
