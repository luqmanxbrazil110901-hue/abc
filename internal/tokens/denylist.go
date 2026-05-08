package tokens

import (
	"bufio"
	"os"
	"strings"
)

type DenyEntry struct {
	Address  string
	Label    string
	Category string
}

// LoadDenylist reads denylist.csv, skipping comment lines starting with '#'.
func LoadDenylist(path string) ([]DenyEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []DenyEntry
	scanner := bufio.NewScanner(f)
	header := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if header {
			header = false
			continue // skip csv header
		}
		parts := strings.SplitN(line, ",", 3)
		if len(parts) < 3 {
			continue
		}
		out = append(out, DenyEntry{
			Address:  strings.ToLower(strings.TrimSpace(parts[0])),
			Label:    strings.TrimSpace(parts[1]),
			Category: strings.TrimSpace(parts[2]),
		})
	}
	return out, scanner.Err()
}

// DenyAddresses returns just the lowercased addresses.
func DenyAddresses(list []DenyEntry) []string {
	addrs := make([]string, len(list))
	for i, e := range list {
		addrs[i] = e.Address
	}
	return addrs
}
