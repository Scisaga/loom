package netx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Only answers for the exact question or its in-message CNAME chain may become
// connection addresses. Compression, question and section bounds are checked
// before reading data; unrelated additional addresses never supply a target.
func DNSAnswers(query, answer []byte, kind uint16) ([]netip.Addr, error) {
	resolved, err := dnsAnswersWithTTL(query, answer, kind)
	return resolved.addresses, err
}

type certifiedDNSAnswer struct {
	addresses []netip.Addr
	ttl       uint32
}

func dnsAnswersWithTTL(query, answer []byte, kind uint16) (certifiedDNSAnswer, error) {
	empty := certifiedDNSAnswer{}
	invalid := errors.New("certified DNS response is malformed, mismatched, failed or truncated")
	if len(query) < 17 || len(answer) < len(query) || !bytes.Equal(query[:2], answer[:2]) ||
		binary.BigEndian.Uint16(answer[2:4])&0xfa0f != 0x8000 || binary.BigEndian.Uint16(answer[4:6]) != 1 ||
		!bytes.Equal(query[12:], answer[12:len(query)]) {
		return empty, invalid
	}
	name, _, err := dnsName(query, 12)
	if err != nil {
		return empty, invalid
	}
	type record struct {
		owner   string
		address netip.Addr
		ttl     uint32
	}
	var records []record
	type aliasRecord struct {
		name string
		ttl  uint32
	}
	aliases := map[string]aliasRecord{}
	counts := []int{int(binary.BigEndian.Uint16(answer[6:8])), int(binary.BigEndian.Uint16(answer[8:10])), int(binary.BigEndian.Uint16(answer[10:12]))}
	at := len(query)
	for section, count := range counts {
		for range count {
			owner, next, err := dnsName(answer, at)
			if err != nil || next+10 > len(answer) {
				return empty, invalid
			}
			typ, class := binary.BigEndian.Uint16(answer[next:]), binary.BigEndian.Uint16(answer[next+2:])
			ttl := binary.BigEndian.Uint32(answer[next+4:])
			if ttl > 1<<31-1 {
				ttl = 0
			}
			length := int(binary.BigEndian.Uint16(answer[next+8:]))
			at = next + 10
			end := at + length
			if end > len(answer) {
				return empty, invalid
			}
			if section == 0 && class == 1 {
				if typ == 5 {
					alias, consumed, err := dnsName(answer, at)
					if err != nil || consumed != end {
						return empty, invalid
					}
					if previous, exists := aliases[owner]; exists {
						if previous.name != "" && previous.name != alias {
							return empty, invalid
						}
						ttl = min(ttl, previous.ttl)
					}
					aliases[owner] = aliasRecord{alias, ttl}
				} else if typ == kind {
					if kind == 1 && length != 4 || kind == 28 && length != 16 {
						return empty, invalid
					}
					address, ok := netip.AddrFromSlice(answer[at:end])
					if !ok {
						return empty, invalid
					}
					records = append(records, record{owner, address.Unmap(), ttl})
				}
			}
			at = end
		}
	}
	if at != len(answer) {
		return empty, invalid
	}
	seen := map[string]bool{}
	result := certifiedDNSAnswer{ttl: 1<<31 - 1}
	for aliases[name].name != "" {
		if seen[name] {
			return empty, invalid
		}
		seen[name] = true
		alias := aliases[name]
		result.ttl = min(result.ttl, alias.ttl)
		name = alias.name
	}
	for _, value := range records {
		if value.owner == name {
			result.addresses = append(result.addresses, value.address)
			result.ttl = min(result.ttl, value.ttl)
		}
	}
	if len(result.addresses) == 0 {
		return empty, nil
	}
	return result, nil
}

func dnsName(message []byte, at int) (string, int, error) {
	invalid := errors.New("invalid DNS name")
	var labels []string
	next, size := -1, 0
	for steps := 0; steps < 128 && at < len(message); steps++ {
		length := int(message[at])
		if length == 0 {
			if next < 0 {
				next = at + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		}
		if length&0xc0 == 0xc0 {
			if at+1 >= len(message) {
				return "", 0, invalid
			}
			pointer := (length&0x3f)<<8 | int(message[at+1])
			if pointer >= at {
				return "", 0, invalid
			}
			if next < 0 {
				next = at + 2
			}
			at = pointer
			continue
		}
		if length > 63 || at+1+length > len(message) {
			return "", 0, invalid
		}
		size += length + 1
		if size > 254 {
			return "", 0, invalid
		}
		labels = append(labels, string(message[at+1:at+1+length]))
		at += length + 1
	}
	return "", 0, invalid
}
