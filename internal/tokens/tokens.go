package tokens

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

type Token struct {
	Address  string
	Symbol   string
	Decimals uint8
	MinValue float64
}

// Load reads tokens.csv and returns the token list.
func Load(path string) ([]Token, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.TrimLeadingSpace = true

	// skip header
	if _, err := r.Read(); err != nil {
		return nil, err
	}

	var out []Token
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 4 {
			continue
		}
		dec, err := strconv.ParseUint(strings.TrimSpace(rec[2]), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("bad decimals for %s: %w", rec[1], err)
		}
		minVal, err := strconv.ParseFloat(strings.TrimSpace(rec[3]), 64)
		if err != nil {
			return nil, fmt.Errorf("bad min_value for %s: %w", rec[1], err)
		}
		out = append(out, Token{
			Address:  strings.ToLower(strings.TrimSpace(rec[0])),
			Symbol:   strings.TrimSpace(rec[1]),
			Decimals: uint8(dec),
			MinValue: minVal,
		})
	}
	return out, nil
}

// Addresses returns just the lowercased contract addresses.
func Addresses(list []Token) []string {
	addrs := make([]string, len(list))
	for i, t := range list {
		addrs[i] = t.Address
	}
	return addrs
}

// DecimalsMap returns address → decimals lookup.
func DecimalsMap(list []Token) map[string]uint8 {
	m := make(map[string]uint8, len(list))
	for _, t := range list {
		m[t.Address] = t.Decimals
	}
	return m
}

// MinValueMap returns address → min_value lookup.
func MinValueMap(list []Token) map[string]float64 {
	m := make(map[string]float64, len(list))
	for _, t := range list {
		m[t.Address] = t.MinValue
	}
	return m
}
