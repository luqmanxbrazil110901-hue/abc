package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

type Client struct {
	conn driver.Conn
}

func New(host string, port int, db string) (*Client, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr:        []string{fmt.Sprintf("%s:%d", host, port)},
		Auth:        clickhouse.Auth{Database: db},
		DialTimeout: 10 * time.Second,
		Compression: &clickhouse.Compression{Method: clickhouse.CompressionLZ4},
		Settings: clickhouse.Settings{
			"max_insert_block_size":      100_000,
			"async_insert":               0,
			"wait_for_async_insert":      0,
		},
	})
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

type Transfer struct {
	BlockNumber uint64
	BlockTime   time.Time
	TxHash      string
	LogIndex    uint32
	Contract    string
	FromAddr    string
	ToAddr      string
	ValueRaw    string
	ValueF64    float64
}

func (c *Client) InsertTransfers(ctx context.Context, rows []Transfer) error {
	batch, err := c.conn.PrepareBatch(ctx, "INSERT INTO transfers")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := batch.Append(
			r.BlockNumber,
			r.BlockTime,
			r.TxHash,
			r.LogIndex,
			r.Contract,
			r.FromAddr,
			r.ToAddr,
			r.ValueRaw,
			r.ValueF64,
		); err != nil {
			return err
		}
	}
	return batch.Send()
}

func (c *Client) UpsertToken(ctx context.Context, contract, symbol string, decimals uint8, minValue float64) error {
	return c.conn.Exec(ctx,
		"INSERT INTO tokens (contract, symbol, decimals, min_value) VALUES (?, ?, ?, ?)",
		contract, symbol, decimals, minValue,
	)
}

func (c *Client) GetTokenDecimals(ctx context.Context, contract string) (uint8, bool) {
	var d uint8
	err := c.conn.QueryRow(ctx,
		"SELECT decimals FROM tokens FINAL WHERE contract = ? LIMIT 1",
		contract,
	).Scan(&d)
	return d, err == nil
}

func (c *Client) LoadDenylist(ctx context.Context, entries []struct{ Address, Label, Category string }) error {
	batch, err := c.conn.PrepareBatch(ctx, "INSERT INTO denylist")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := batch.Append(e.Address, e.Label, e.Category); err != nil {
			return err
		}
	}
	return batch.Send()
}

func (c *Client) EnsurePricesTable(ctx context.Context) error {
	return c.conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS prices (
			contract   String,
			price_usd  Float64,
			updated_at DateTime DEFAULT now()
		) ENGINE = ReplacingMergeTree(updated_at)
		ORDER BY contract
	`)
}

func (c *Client) Conn() driver.Conn { return c.conn }

func (c *Client) Close() error {
	return c.conn.Close()
}
