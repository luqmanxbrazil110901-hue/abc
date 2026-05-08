package indexer

import (
	"context"
	"sync"

	"phishing-detector/internal/clickhouse"
	"phishing-detector/internal/rpc"
)

type decimalsCache struct {
	mu    sync.RWMutex
	cache map[string]uint8
	rpc   *rpc.Client
	ch    *clickhouse.Client
}

func newDecimalsCache(r *rpc.Client, ch *clickhouse.Client, static map[string]uint8) *decimalsCache {
	cache := make(map[string]uint8, len(static))
	for k, v := range static {
		cache[k] = v
	}
	return &decimalsCache{cache: cache, rpc: r, ch: ch}
}

func (d *decimalsCache) Get(ctx context.Context, contract string) uint8 {
	d.mu.RLock()
	if v, ok := d.cache[contract]; ok {
		d.mu.RUnlock()
		return v
	}
	d.mu.RUnlock()

	if dec, ok := d.ch.GetTokenDecimals(ctx, contract); ok {
		d.set(contract, dec)
		return dec
	}

	dec, _ := d.rpc.TokenDecimals(ctx, contract)
	d.set(contract, dec)
	go d.ch.UpsertToken(context.Background(), contract, "", dec, 0) //nolint:errcheck
	return dec
}

func (d *decimalsCache) set(contract string, dec uint8) {
	d.mu.Lock()
	d.cache[contract] = dec
	d.mu.Unlock()
}
