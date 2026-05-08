package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	goch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	internalch "phishing-detector/internal/clickhouse"
)

var db driver.Conn

func main() {
	chHost  := flag.String("ch-host",       "127.0.0.1",  "ClickHouse host")
	chPort  := flag.Int("ch-port",          9000,          "ClickHouse native port")
	chDB    := flag.String("ch-db",         "phishing",    "ClickHouse database")
	listen  := flag.String("listen",        ":8181",       "HTTP listen address")
	flag.Parse()

	var err error
	db, err = goch.Open(&goch.Options{
		Addr:        []string{fmt.Sprintf("%s:%d", *chHost, *chPort)},
		Auth:        goch.Auth{Database: *chDB},
		DialTimeout: 10 * time.Second,
		Compression: &goch.Compression{Method: goch.CompressionLZ4},
	})
	if err != nil {
		log.Fatalf("clickhouse: %v", err)
	}

	// Ensure prices table exists.
	chClient, err := internalch.New(*chHost, *chPort, *chDB)
	if err != nil {
		log.Fatalf("clickhouse client: %v", err)
	}
	if err := chClient.EnsurePricesTable(context.Background()); err != nil {
		log.Fatalf("create prices table: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/", apiRouter)
	mux.Handle("/", http.FileServer(http.Dir("web")))

	log.Printf("listening on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func apiRouter(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	days := parseDays(r)
	minR := parseMinRecipients(r)

	switch {
	case len(parts) == 2 && parts[1] == "stats":
		statsHandler(w, r.Context())
	case len(parts) == 2 && parts[1] == "contracts":
		contractsHandler(w, r.Context(), days, minR)
	case len(parts) == 3 && parts[1] == "contracts":
		contractDetailHandler(w, r.Context(), parts[2], days)
	case len(parts) == 3 && parts[1] == "collection":
		collectionSendersHandler(w, r.Context(), parts[2], days)
	case len(parts) == 3 && parts[1] == "vanity":
		vanitySourcesHandler(w, r.Context(), parts[2], days)
	default:
		http.NotFound(w, r)
	}
}

func parseDays(r *http.Request) int {
	d, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if d <= 0 || d > 90 { return 10 }
	return d
}

func parseMinRecipients(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("min_recipients"))
	if n <= 0 { return 100 }
	return n
}

func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("json encode: %v", err)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	log.Printf("query error: %v", err)
	w.WriteHeader(500)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func safe(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) { return 0 }
	return f
}

// ── Stats ─────────────────────────────────────────────────────────────────────

type Stats struct {
	TotalTransfers uint64 `json:"total_transfers"`
	TotalContracts uint64 `json:"total_contracts"`
	LatestBlock    uint64 `json:"latest_block"`
}

func statsHandler(w http.ResponseWriter, ctx context.Context) {
	var s Stats
	db.QueryRow(ctx,
		"SELECT count(), countDistinct(contract), max(block_number) FROM transfers",
	).Scan(&s.TotalTransfers, &s.TotalContracts, &s.LatestBlock)
	writeJSON(w, s)
}

// ── Contracts list ────────────────────────────────────────────────────────────

type ContractRow struct {
	Contract         string  `json:"contract"`
	Symbol           string  `json:"symbol"`
	UniqueRecipients uint64  `json:"unique_recipients"`
	TotalTransfers   uint64  `json:"total_transfers"`
	MedianValue      float64 `json:"median_value"`
}

func contractsHandler(w http.ResponseWriter, ctx context.Context, days, minR int) {
	rows, err := db.Query(ctx, `
		SELECT from_addr                AS contract,
		       ''                       AS symbol,
		       countDistinct(to_addr)   AS unique_recipients,
		       count()                  AS total_transfers,
		       median(value_f64)        AS median_value
		FROM transfers
		WHERE block_time >= now() - INTERVAL ? DAY
		GROUP BY from_addr
		HAVING unique_recipients >= ?
		   AND max(value_f64) < 1.0
		ORDER BY unique_recipients DESC
		LIMIT 200
	`, days, minR)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()

	out := make([]ContractRow, 0, 64)
	for rows.Next() {
		var r ContractRow
		if err := rows.Scan(&r.Contract, &r.Symbol, &r.UniqueRecipients, &r.TotalTransfers, &r.MedianValue); err != nil {
			continue
		}
		r.MedianValue = safe(r.MedianValue)
		out = append(out, r)
	}
	writeJSON(w, out)
}

// ── Contract detail ───────────────────────────────────────────────────────────

type CollectionWallet struct {
	Address        string  `json:"address"`
	VanityCount    uint64  `json:"vanity_count"`
	TotalUSD       float64 `json:"total_usd"`
	TxCount        uint64  `json:"tx_count"`
}

type ContractDetail struct {
	Contract          string             `json:"contract"`
	Symbol            string             `json:"symbol"`
	UniqueRecipients  uint64             `json:"unique_recipients"`
	TotalTransfers    uint64             `json:"total_transfers"`
	MedianValue       float64            `json:"median_value"`
	CollectionWallets []CollectionWallet `json:"collection_wallets"`
}

func contractDetailHandler(w http.ResponseWriter, ctx context.Context, addr string, days int) {
	detail := ContractDetail{Contract: addr, CollectionWallets: []CollectionWallet{}}

	db.QueryRow(ctx, `
		SELECT '', countDistinct(to_addr), count(), median(value_f64)
		FROM transfers
		WHERE from_addr = ? AND block_time >= now() - INTERVAL ? DAY
	`, addr, days).Scan(&detail.Symbol, &detail.UniqueRecipients, &detail.TotalTransfers, &detail.MedianValue)
	detail.MedianValue = safe(detail.MedianValue)

	// Collection wallets: addresses where the total USD received from vanity wallets > $1.
	// Joining on prices excludes fake/unknown tokens automatically (no price = excluded).
	rows, err := db.Query(ctx, `
		SELECT t.to_addr,
		       countDistinct(t.from_addr)            AS vanity_count,
		       sum(t.value_f64 * p.price_usd)        AS total_usd,
		       count()                               AS tx_count
		FROM transfers AS t
		INNER JOIN (
			SELECT DISTINCT to_addr AS addr
			FROM transfers
			WHERE from_addr = ? AND block_time >= now() - INTERVAL ? DAY
		) AS vanity ON t.from_addr = vanity.addr
		INNER JOIN (SELECT contract, price_usd FROM prices FINAL WHERE price_usd > 0) AS p
			ON t.contract = p.contract
		WHERE t.block_time >= now() - INTERVAL ? DAY
		  AND t.to_addr NOT IN (SELECT address FROM denylist FINAL)
		GROUP BY t.to_addr
		HAVING vanity_count >= 2
		   AND total_usd > 1.0
		ORDER BY total_usd DESC
		LIMIT 20
	`, addr, days, days)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var cw CollectionWallet
		if err := rows.Scan(&cw.Address, &cw.VanityCount, &cw.TotalUSD, &cw.TxCount); err != nil {
			continue
		}
		cw.TotalUSD = safe(cw.TotalUSD)
		detail.CollectionWallets = append(detail.CollectionWallets, cw)
	}
	writeJSON(w, detail)
}

// ── Collection wallet → senders ───────────────────────────────────────────────

type SenderRow struct {
	FromAddr string  `json:"from_addr"`
	TotalUSD float64 `json:"total_usd"`
	TxCount  uint64  `json:"tx_count"`
	Contract string  `json:"contract"`
	Symbol   string  `json:"symbol"`
}

func collectionSendersHandler(w http.ResponseWriter, ctx context.Context, addr string, days int) {
	rows, err := db.Query(ctx, `
		SELECT t.from_addr,
		       sum(t.value_f64 * p.price_usd)        AS total_usd,
		       count()                               AS tx_count,
		       t.contract,
		       coalesce(any(tk.symbol), '')          AS symbol
		FROM transfers AS t
		INNER JOIN (SELECT contract, price_usd FROM prices FINAL WHERE price_usd > 0) AS p
			ON t.contract = p.contract
		LEFT JOIN (SELECT contract, symbol FROM tokens FINAL) AS tk
			ON t.contract = tk.contract
		WHERE t.to_addr = ?
		  AND t.block_time >= now() - INTERVAL ? DAY
		GROUP BY t.from_addr, t.contract
		HAVING total_usd > 0.01
		ORDER BY total_usd DESC
		LIMIT 100
	`, addr, days)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()

	out := make([]SenderRow, 0, 64)
	for rows.Next() {
		var r SenderRow
		if err := rows.Scan(&r.FromAddr, &r.TotalUSD, &r.TxCount, &r.Contract, &r.Symbol); err != nil {
			continue
		}
		r.TotalUSD = safe(r.TotalUSD)
		out = append(out, r)
	}
	writeJSON(w, out)
}

// ── Vanity wallet → sources ───────────────────────────────────────────────────

type SourceRow struct {
	FromAddr      string  `json:"from_addr"`
	TotalReceived float64 `json:"total_received"`
	TxCount       uint64  `json:"tx_count"`
	Contract      string  `json:"contract"`
	Symbol        string  `json:"symbol"`
}

func vanitySourcesHandler(w http.ResponseWriter, ctx context.Context, addr string, days int) {
	rows, err := db.Query(ctx, `
		SELECT from_addr,
		       sum(value_f64)               AS total_received,
		       count()                      AS tx_count,
		       contract,
		       coalesce(any(tk.symbol), '') AS symbol
		FROM transfers
		LEFT JOIN (SELECT contract, symbol FROM tokens FINAL) AS tk USING (contract)
		WHERE to_addr = ? AND block_time >= now() - INTERVAL ? DAY
		GROUP BY from_addr, contract
		ORDER BY total_received DESC
		LIMIT 100
	`, addr, days)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()

	out := make([]SourceRow, 0, 32)
	for rows.Next() {
		var r SourceRow
		if err := rows.Scan(&r.FromAddr, &r.TotalReceived, &r.TxCount, &r.Contract, &r.Symbol); err != nil {
			continue
		}
		r.TotalReceived = safe(r.TotalReceived)
		out = append(out, r)
	}
	writeJSON(w, out)
}
