package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"phishing-detector/internal/clickhouse"
	"phishing-detector/internal/indexer"
	"phishing-detector/internal/rpc"
	"phishing-detector/internal/tokens"
)

func main() {
	rpcURL    := flag.String("rpc",       "http://100.100.0.127:8545", "Ethereum JSON-RPC endpoint")
	chHost    := flag.String("ch-host",   "127.0.0.1",                 "ClickHouse host")
	chPort    := flag.Int("ch-port",      9000,                         "ClickHouse native port")
	chDB      := flag.String("ch-db",     "phishing",                   "ClickHouse database")
	workers   := flag.Int("workers",      20,                            "parallel fetch workers")
	days      := flag.Int("days",         10,                            "days to backfill on first run")
	tokensCSV := flag.String("tokens",    "tokens.csv",                  "path to tokens CSV")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	tkns, err := tokens.Load(*tokensCSV)
	if err != nil {
		log.Fatalf("load tokens: %v", err)
	}
	log.Printf("loaded %d tokens from %s", len(tkns), *tokensCSV)

	rpcClient := rpc.New(*rpcURL)

	chClient, err := clickhouse.New(*chHost, *chPort, *chDB)
	if err != nil {
		log.Fatalf("clickhouse connect: %v", err)
	}
	defer chClient.Close()

	// Seed tokens table with known decimals so ClickHouse queries can JOIN on it.
	for _, t := range tkns {
		if err := chClient.UpsertToken(ctx, t.Address, t.Symbol, t.Decimals, t.MinValue); err != nil {
			log.Printf("warn: upsert token %s: %v", t.Symbol, err)
		}
	}

	latest, err := rpcClient.BlockNumber(ctx)
	if err != nil {
		log.Fatalf("get block number: %v", err)
	}

	startBlock := latest - uint64(*days)*6_500

	// No address filter — index ALL ERC-20 Transfer events.
	// Trusted token decimals are pre-seeded; unknown tokens fall back to eth_call.
	idx := indexer.New(rpcClient, chClient, *workers, nil, tokens.DecimalsMap(tkns))

	log.Printf("starting backfill: %d days = blocks %d–%d", *days, startBlock, latest)
	if err := idx.Backfill(ctx, startBlock, latest); err != nil {
		log.Printf("backfill stopped: %v", err)
	}

	if ctx.Err() != nil {
		return
	}

	log.Println("backfill complete, switching to live tail")
	if err := idx.LiveTail(ctx, latest); err != nil && ctx.Err() == nil {
		log.Fatalf("live tail: %v", err)
	}
}
