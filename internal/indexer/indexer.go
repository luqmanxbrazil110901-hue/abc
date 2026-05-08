package indexer

import (
	"context"
	"log"
	"time"

	"phishing-detector/internal/clickhouse"
	"phishing-detector/internal/rpc"
)

const (
	batchSize = 10_000
	chunkSize = 500
)

type Indexer struct {
	rpc       *rpc.Client
	ch        *clickhouse.Client
	decimals  *decimalsCache
	addresses []string // contract address filter for eth_getLogs
	workers   int
}

func New(r *rpc.Client, ch *clickhouse.Client, workers int, addresses []string, staticDecimals map[string]uint8) *Indexer {
	return &Indexer{
		rpc:       r,
		ch:        ch,
		decimals:  newDecimalsCache(r, ch, staticDecimals),
		addresses: addresses,
		workers:   workers,
	}
}

// Backfill indexes [startBlock, endBlock] using the worker pool.
func (idx *Indexer) Backfill(ctx context.Context, startBlock, endBlock uint64) error {
	total := endBlock - startBlock + 1
	log.Printf("backfill: blocks %d–%d (%d blocks, %d token filters)", startBlock, endBlock, total, len(idx.addresses))

	in := make(chan chunk, idx.workers*4)
	out := make(chan chunkResult, idx.workers*4)

	go func() {
		defer close(in)
		for b := startBlock; b <= endBlock; b += chunkSize {
			end := b + chunkSize - 1
			if end > endBlock {
				end = endBlock
			}
			select {
			case in <- chunk{b, end}:
			case <-ctx.Done():
				return
			}
		}
	}()

	runPool(ctx, idx.rpc, idx.addresses, in, out, idx.workers)
	return idx.drain(ctx, out, endBlock)
}

// LiveTail continuously indexes new blocks as they are produced.
func (idx *Indexer) LiveTail(ctx context.Context, fromBlock uint64) error {
	current := fromBlock
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()

	log.Printf("live tail: starting from block %d", current)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			latest, err := idx.rpc.BlockNumber(ctx)
			if err != nil {
				log.Printf("live tail: blockNumber error: %v", err)
				continue
			}
			if latest <= current {
				continue
			}

			in := make(chan chunk, idx.workers*4)
			out := make(chan chunkResult, idx.workers*4)
			go func(from, to uint64) {
				defer close(in)
				for b := from; b <= to; b += chunkSize {
					end := b + chunkSize - 1
					if end > to {
						end = to
					}
					in <- chunk{b, end}
				}
			}(current+1, latest)

			runPool(ctx, idx.rpc, idx.addresses, in, out, idx.workers)
			if err := idx.drain(ctx, out, latest); err != nil {
				log.Printf("live tail: drain error: %v", err)
				continue
			}
			current = latest
		}
	}
}

// drain reads chunkResults, parses them, and batch-inserts into ClickHouse.
func (idx *Indexer) drain(ctx context.Context, out <-chan chunkResult, tipBlock uint64) error {
	var (
		buf      []clickhouse.Transfer
		inserted int
		lastLog  = time.Now()
	)

	flush := func() {
		if len(buf) == 0 {
			return
		}
		if err := idx.ch.InsertTransfers(ctx, buf); err != nil {
			log.Printf("insert error: %v", err)
		}
		inserted += len(buf)
		buf = buf[:0]
	}

	for r := range out {
		if r.err != nil {
			log.Printf("chunk %d-%d error: %v", r.chunk.from, r.chunk.to, r.err)
			continue
		}
		if len(r.logs) == 0 {
			continue
		}

		blockTime, err := idx.rpc.BlockTimestamp(ctx, r.chunk.from)
		if err != nil {
			blockTime = time.Now().Add(-time.Duration(tipBlock-r.chunk.from) * 12 * time.Second)
		}

		for _, l := range r.logs {
			dec := idx.decimals.Get(ctx, l.Address)

			blockNum, _ := rpc.HexToUint64(l.BlockNumber)
			t := blockTime.Add(time.Duration(blockNum-r.chunk.from) * 12 * time.Second)

			transfer, err := parseTransfer(l, dec, t)
			if err != nil {
				continue
			}
			buf = append(buf, transfer)
		}

		if len(buf) >= batchSize {
			flush()
		}

		if time.Since(lastLog) >= 10*time.Second {
			log.Printf("progress: block %d / %d | inserted %d transfers",
				r.chunk.to, tipBlock, inserted)
			lastLog = time.Now()
		}
	}

	flush()
	log.Printf("done: inserted %d transfers up to block %d", inserted, tipBlock)
	return nil
}
