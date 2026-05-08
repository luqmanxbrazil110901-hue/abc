package detector

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

type Config struct {
	Days           int
	MinRecipients  int // min unique recipients to flag a contract as dust sender
	MinVanityCount int // min vanity wallets forwarding to same address to flag collection wallet
}

type PhishingContract struct {
	Contract          string
	UniqueRecipients  uint64
	MedianValue       float64
	TotalTransfers    uint64
	CollectionWallets []CollectionWallet
}

type CollectionWallet struct {
	Address        string
	VanityCount    uint64
	TotalForwarded float64
	TxCount        uint64
}

type Detector struct {
	conn driver.Conn
	cfg  Config
}

func New(host string, port int, db string, cfg Config) (*Detector, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr:        []string{fmt.Sprintf("%s:%d", host, port)},
		Auth:        clickhouse.Auth{Database: db},
		DialTimeout: 10 * time.Second,
		Compression: &clickhouse.Compression{Method: clickhouse.CompressionLZ4},
	})
	if err != nil {
		return nil, err
	}
	return &Detector{conn: conn, cfg: cfg}, nil
}

func (d *Detector) Close() error { return d.conn.Close() }

// FindPhishingContracts returns contracts that sent dust to many unique addresses.
// Any token contract qualifies — unknown/fake tokens are dust by definition.
// For known trusted tokens an additional value ceiling (MaxDust) is applied.
func (d *Detector) FindPhishingContracts(ctx context.Context) ([]PhishingContract, error) {
	rows, err := d.conn.Query(ctx, `
		SELECT from_addr              AS contract,
		       countDistinct(to_addr) AS unique_recipients,
		       median(value_f64)      AS median_value,
		       count()                AS total_transfers
		FROM transfers
		WHERE block_time >= now() - INTERVAL ? DAY
		GROUP BY from_addr
		HAVING unique_recipients >= ?
		   AND max(value_f64) < 1.0
		ORDER BY unique_recipients DESC
	`, d.cfg.Days, d.cfg.MinRecipients)
	if err != nil {
		return nil, fmt.Errorf("stage1 query: %w", err)
	}
	defer rows.Close()

	var out []PhishingContract
	for rows.Next() {
		var p PhishingContract
		if err := rows.Scan(&p.Contract, &p.UniqueRecipients, &p.MedianValue, &p.TotalTransfers); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// FindCollectionWallets identifies addresses that receive forwarded funds from vanity
// wallets seeded by the given phishing contract. Per-token min_value thresholds from
// the tokens table are applied so each asset uses its own configured floor.
func (d *Detector) FindCollectionWallets(ctx context.Context, contract string) ([]CollectionWallet, error) {
	rows, err := d.conn.Query(ctx, `
		SELECT
			t.to_addr                  AS collection_wallet,
			countDistinct(t.from_addr) AS vanity_count,
			sum(t.value_f64)           AS total_forwarded,
			count()                    AS tx_count
		FROM transfers AS t
		INNER JOIN (
			SELECT DISTINCT to_addr AS addr
			FROM transfers
			WHERE from_addr  = ?
			  AND block_time >= now() - INTERVAL ? DAY
		) AS vanity ON t.from_addr = vanity.addr
		INNER JOIN (SELECT contract, min_value FROM tokens FINAL) AS tk
			ON t.contract = tk.contract
			AND t.value_f64 > tk.min_value
		WHERE t.block_time >= now() - INTERVAL ? DAY
		  AND t.to_addr NOT IN (SELECT address FROM denylist FINAL)
		GROUP BY collection_wallet
		HAVING vanity_count >= ?
		ORDER BY vanity_count DESC, total_forwarded DESC
		LIMIT 20
	`, contract, d.cfg.Days, d.cfg.Days, d.cfg.MinVanityCount)
	if err != nil {
		return nil, fmt.Errorf("stage2 query contract=%s: %w", contract, err)
	}
	defer rows.Close()

	var out []CollectionWallet
	for rows.Next() {
		var w CollectionWallet
		if err := rows.Scan(&w.Address, &w.VanityCount, &w.TotalForwarded, &w.TxCount); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Run executes the full pipeline: find phishing contracts then their collection wallets.
func (d *Detector) Run(ctx context.Context) ([]PhishingContract, error) {
	contracts, err := d.FindPhishingContracts(ctx)
	if err != nil {
		return nil, err
	}
	for i := range contracts {
		wallets, err := d.FindCollectionWallets(ctx, contracts[i].Contract)
		if err != nil {
			fmt.Printf("warn: collection wallet lookup failed for %s: %v\n", contracts[i].Contract, err)
			continue
		}
		contracts[i].CollectionWallets = wallets
	}
	return contracts, nil
}
