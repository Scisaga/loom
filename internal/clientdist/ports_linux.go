package clientdist

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Inspect only kernel socket tables. No listener, route, DNS or firewall is
// created, and the result is an instantaneous observation, not a reservation.
func occupiedPorts(protocol string) ([]int, error) {
	seen := map[int]bool{}
	for _, suffix := range []string{"", "6"} {
		body, err := os.ReadFile("/proc/net/" + protocol + suffix)
		if err != nil {
			return nil, fmt.Errorf("socket occupancy could not be read")
		}
		scanner := bufio.NewScanner(bytes.NewReader(body))
		scanner.Scan()
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				return nil, fmt.Errorf("socket occupancy is malformed")
			}
			if protocol == "tcp" && fields[3] != "0A" {
				continue
			}
			_, portText, ok := strings.Cut(fields[1], ":")
			if !ok {
				return nil, fmt.Errorf("socket address is malformed")
			}
			port, err := strconv.ParseUint(portText, 16, 16)
			if err != nil {
				return nil, fmt.Errorf("socket port is malformed")
			}
			if port != 0 {
				seen[int(port)] = true
			}
		}
		if scanner.Err() != nil {
			return nil, scanner.Err()
		}
	}
	result := make([]int, 0, len(seen))
	for port := range seen {
		result = append(result, port)
	}
	sort.Ints(result)
	return result, nil
}
