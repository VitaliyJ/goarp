package goarp

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

type ARPRecord struct {
	IP  string
	MAC string
}

func ReadARPTable(interfaceName string) ([]ARPRecord, error) {
	data, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return nil, fmt.Errorf("arp command execution error: %w", err)
	}

	lines := strings.Split(string(data), "\n")
	var table = make([]ARPRecord, 0, len(lines))

	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		if !slices.Contains(fields, interfaceName) {
			continue
		}

		table = append(table, ARPRecord{
			IP:  strings.NewReplacer("(", "", ")", "").Replace(fields[1]),
			MAC: normalizeMAC(fields[3]),
		})
	}

	return table, nil
}

func normalizeMAC(mac string) string {
	parts := strings.Split(mac, ":")
	normalized := make([]string, 0, len(parts))

	for _, part := range parts {
		normalizedPart := part
		if len(part) == 1 {
			normalizedPart = "0" + part
		}

		normalized = append(normalized, normalizedPart)
	}

	return strings.Join(normalized, ":")
}
