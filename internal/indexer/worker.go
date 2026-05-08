package indexer

import (
	"context"
	"strings"
	"sync"

	"phishing-detector/internal/rpc"
)

type chunk struct{ from, to uint64 }

type chunkResult struct {
	chunk chunk
	logs  []rpc.Log
	err   error
}

// runPool fans work out to `n` goroutines. It closes `out` when all workers finish.
func runPool(ctx context.Context, client *rpc.Client, addresses []string, in <-chan chunk, out chan<- chunkResult, n int) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range in {
				logs, err := fetchSplit(ctx, client, addresses, c)
				select {
				case out <- chunkResult{chunk: c, logs: logs, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()
}

// fetchSplit calls eth_getLogs and recursively halves the range if the node
// returns a "too large" / result-limit error.
func fetchSplit(ctx context.Context, client *rpc.Client, addresses []string, c chunk) ([]rpc.Log, error) {
	logs, err := client.GetLogs(ctx, c.from, c.to, addresses)
	if err == nil {
		return logs, nil
	}

	// Geth returns -32005 or a message containing "limit" or "too large"
	msg := strings.ToLower(err.Error())
	if !(strings.Contains(msg, "limit") || strings.Contains(msg, "too large") || strings.Contains(msg, "-32005")) {
		return nil, err
	}
	if c.to-c.from < 5 {
		return nil, err // can't split further
	}

	mid := (c.from + c.to) / 2
	left, err1 := fetchSplit(ctx, client, addresses, chunk{c.from, mid})
	right, err2 := fetchSplit(ctx, client, addresses, chunk{mid + 1, c.to})
	if err1 != nil {
		return nil, err1
	}
	if err2 != nil {
		return nil, err2
	}
	return append(left, right...), nil
}
