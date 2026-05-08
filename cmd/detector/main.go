package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"phishing-detector/internal/clickhouse"
	"phishing-detector/internal/detector"
	"phishing-detector/internal/tokens"
)

func main() {
	chHost       := flag.String("ch-host",        "127.0.0.1", "ClickHouse host")
	chPort       := flag.Int("ch-port",           9000,        "ClickHouse native port")
	chDB         := flag.String("ch-db",          "phishing",  "ClickHouse database")
	days         := flag.Int("days",              10,          "look-back window in days")
	minRecip     := flag.Int("min-recipients",    200,         "min unique dust recipients to flag a contract")
	minVanity    := flag.Int("min-vanity-count",  5,           "min vanity wallets forwarding to same address")
	contract     := flag.String("contract",       "",          "analyse a specific contract (skips stage 1)")
	denylistCSV  := flag.String("denylist",       "denylist.csv", "path to denylist CSV")
	jsonOut      := flag.Bool("json",             false,       "output JSON instead of table")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	cfg := detector.Config{
		Days:           *days,
		MinRecipients:  *minRecip,
		MinVanityCount: *minVanity,
	}

	// Seed denylist into ClickHouse so the detector query can anti-join against it.
	deny, err := tokens.LoadDenylist(*denylistCSV)
	if err != nil {
		log.Fatalf("load denylist: %v", err)
	}
	chClient, err := clickhouse.New(*chHost, *chPort, *chDB)
	if err != nil {
		log.Fatalf("clickhouse connect: %v", err)
	}
	entries := make([]struct{ Address, Label, Category string }, len(deny))
	for i, d := range deny {
		entries[i] = struct{ Address, Label, Category string }{d.Address, d.Label, d.Category}
	}
	if err := chClient.LoadDenylist(ctx, entries); err != nil {
		log.Printf("warn: seed denylist: %v", err)
	}
	chClient.Close()
	log.Printf("denylist: %d entries loaded", len(deny))

	det, err := detector.New(*chHost, *chPort, *chDB, cfg)
	if err != nil {
		log.Fatalf("connect: %v", err)
	}
	defer det.Close()

	var results []detector.PhishingContract

	if *contract != "" {
		// single-contract mode: skip stage 1
		wallets, err := det.FindCollectionWallets(ctx, *contract)
		if err != nil {
			log.Fatalf("collection wallet lookup: %v", err)
		}
		results = []detector.PhishingContract{{
			Contract:          *contract,
			CollectionWallets: wallets,
		}}
	} else {
		results, err = det.Run(ctx)
		if err != nil {
			log.Fatalf("detector run: %v", err)
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(results) //nolint:errcheck
		return
	}

	printTable(results)
}

func printTable(results []detector.PhishingContract) {
	if len(results) == 0 {
		fmt.Println("no phishing contracts detected")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	for _, pc := range results {
		fmt.Fprintf(w, "PHISHING CONTRACT\t%s\n", pc.Contract)
		fmt.Fprintf(w, "  unique recipients\t%d\n", pc.UniqueRecipients)
		fmt.Fprintf(w, "  median dust value\t%.8f\n", pc.MedianValue)
		fmt.Fprintf(w, "  total transfers\t%d\n", pc.TotalTransfers)

		if len(pc.CollectionWallets) == 0 {
			fmt.Fprintf(w, "  collection wallets\tnone found\n")
		} else {
			fmt.Fprintf(w, "  COLLECTION WALLETS\t\n")
			fmt.Fprintf(w, "    address\tvanity_count\ttotal_forwarded\ttx_count\n")
			fmt.Fprintf(w, "    -------\t------------\t---------------\t--------\n")
			for _, cw := range pc.CollectionWallets {
				fmt.Fprintf(w, "    %s\t%d\t%.4f\t%d\n",
					cw.Address, cw.VanityCount, cw.TotalForwarded, cw.TxCount)
			}
		}
		fmt.Fprintln(w)
	}

	w.Flush()
}
