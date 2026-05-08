package main

import (
	"context"
	"flag"
	"log"
	"time"

	internalch "phishing-detector/internal/clickhouse"
	"phishing-detector/internal/pricecache"
)

func main() {
	chHost  := flag.String("ch-host",       "127.0.0.1",                  "ClickHouse host")
	chPort  := flag.Int("ch-port",          9000,                          "ClickHouse native port")
	chDB    := flag.String("ch-db",         "phishing",                    "ClickHouse database")
	cgKey   := flag.String("coingecko-key", "",                            "CoinGecko Pro API key")
	every   := flag.Duration("every",       15*time.Minute,                "refresh interval")
	flag.Parse()

	if *cgKey == "" {
		log.Fatal("--coingecko-key is required")
	}

	chClient, err := internalch.New(*chHost, *chPort, *chDB)
	if err != nil {
		log.Fatalf("clickhouse: %v", err)
	}
	defer chClient.Close()

	ctx := context.Background()
	if err := chClient.EnsurePricesTable(ctx); err != nil {
		log.Fatalf("create prices table: %v", err)
	}

	pc := pricecache.New(chClient.Conn(), *cgKey)

	refresh := func() {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if err := pc.Refresh(rctx); err != nil {
			log.Printf("refresh error: %v", err)
		}
	}

	log.Printf("starting price fetcher, interval=%s, ch=%s:%d/%s", *every, *chHost, *chPort, *chDB)
	refresh()
	for range time.Tick(*every) {
		refresh()
	}
}
