package pricecache

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

const cgBaseURL = "https://pro-api.coingecko.com/api/v3"

type Cache struct {
	conn   driver.Conn
	apiKey string
	http   *http.Client
}

func New(conn driver.Conn, apiKey string) *Cache {
	// Force IPv4 — some servers return IPv6 addresses that may not be reachable.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &Cache{
		conn:   conn,
		apiKey: apiKey,
		http:   &http.Client{Timeout: 30 * time.Second, Transport: transport},
	}
}

// Refresh fetches prices for up to 500 most-transferred contracts (value > 0.001)
// and upserts results into the ClickHouse prices table.
func (c *Cache) Refresh(ctx context.Context) error {
	contracts, err := c.topContracts(ctx)
	if err != nil {
		return fmt.Errorf("pricecache top contracts: %w", err)
	}
	if len(contracts) == 0 {
		return nil
	}

	total := 0
	const batchSize = 50
	for i := 0; i < len(contracts); i += batchSize {
		end := i + batchSize
		if end > len(contracts) {
			end = len(contracts)
		}
		prices, err := c.fetchCG(ctx, contracts[i:end])
		if err != nil {
			log.Printf("pricecache: coingecko fetch batch %d: %v", i/batchSize, err)
			continue
		}
		if len(prices) > 0 {
			if err := c.upsert(ctx, prices); err != nil {
				return fmt.Errorf("pricecache upsert: %w", err)
			}
			total += len(prices)
		}
		// be polite to the API between batches
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	log.Printf("pricecache: refreshed %d prices", total)
	return nil
}

// topContracts returns up to 500 contract addresses that have meaningful transfer
// volume — these are the most likely candidates for having a real CoinGecko price.
func (c *Cache) topContracts(ctx context.Context) ([]string, error) {
	rows, err := c.conn.Query(ctx, `
		SELECT contract
		FROM transfers
		WHERE value_f64 > 0.001
		GROUP BY contract
		ORDER BY count() DESC
		LIMIT 500
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			continue
		}
		out = append(out, addr)
	}
	return out, rows.Err()
}

func (c *Cache) fetchCG(ctx context.Context, contracts []string) (map[string]float64, error) {
	url := fmt.Sprintf(
		"%s/simple/token_price/ethereum?contract_addresses=%s&vs_currencies=usd&precision=full",
		cgBaseURL, strings.Join(contracts, ","),
	)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-cg-pro-api-key", c.apiKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var raw map[string]map[string]float64
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	out := make(map[string]float64, len(raw))
	for addr, data := range raw {
		if usd, ok := data["usd"]; ok && usd > 0 {
			out[strings.ToLower(addr)] = usd
		}
	}
	return out, nil
}

func (c *Cache) upsert(ctx context.Context, prices map[string]float64) error {
	batch, err := c.conn.PrepareBatch(ctx, "INSERT INTO prices (contract, price_usd, updated_at)")
	if err != nil {
		return err
	}
	now := time.Now()
	for contract, price := range prices {
		if err := batch.Append(contract, price, now); err != nil {
			return err
		}
	}
	return batch.Send()
}
