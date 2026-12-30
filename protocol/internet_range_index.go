package protocol

import (
	"errors"
	"fmt"
	"hash/maphash"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

type InternetRangeMatch struct {
	ServiceID string
	Rule      InternetRule
}

type InternetRangeConflict struct {
	Rule               InternetRule
	OwnerServiceID     string
	RequestedServiceID string
}

func (conflict *InternetRangeConflict) Error() string {
	return fmt.Sprintf("Internet range rule %q belongs to Service %q", conflict.Rule, conflict.OwnerServiceID)
}

type internetDomainEndpoint struct {
	host string
	port uint16
}

// A domain key is already part of its immutable rule. Only store the
// match once and keep one-based offsets in a sparse, pointer-free array.
// The input size is known up front and no entry is ever removed.
type internetDomainRules struct {
	seed    maphash.Seed
	matches []InternetRangeMatch
	slots   []int
}

func newInternetDomainRules(count int) internetDomainRules {
	if count == 0 {
		return internetDomainRules{}
	}
	// Keep the load below two thirds. The sizing pass counts every
	// possible key, so a miss always reaches an empty slot, even if the
	// probe crosses the end of the array.
	return internetDomainRules{
		seed:    maphash.MakeSeed(),
		matches: make([]InternetRangeMatch, 0, count),
		slots:   make([]int, 1<<bits.Len(uint(count+count/2))),
	}
}

func (d *internetDomainRules) find(host string) (int, InternetRangeMatch) {
	if len(d.slots) == 0 {
		return 0, InternetRangeMatch{}
	}
	mask := len(d.slots) - 1
	for pos := int(maphash.String(d.seed, host)) & mask; ; pos = (pos + 1) & mask {
		offset := d.slots[pos]
		if offset == 0 {
			return pos, InternetRangeMatch{}
		}
		match := d.matches[offset-1]
		if strings.TrimPrefix(string(match.Rule), "+.") == host {
			return pos, match
		}
	}
}

func (d *internetDomainRules) add(host string, entry InternetRangeMatch) error {
	// Invalid input or a future change to rule classification must
	// never overfill the fixed table or silently overwrite an owner.
	if len(d.matches) == cap(d.matches) {
		return errors.New("Internet domain index capacity exceeded")
	}
	pos, prior := d.find(host)
	if prior.ServiceID != "" {
		return &InternetRangeConflict{Rule: entry.Rule, OwnerServiceID: prior.ServiceID, RequestedServiceID: entry.ServiceID}
	}
	d.matches = append(d.matches, entry)
	d.slots[pos] = len(d.matches)
	return nil
}

type InternetRangeIndex struct {
	emptyScopes     map[string]bool
	domainEndpoints map[internetDomainEndpoint]InternetRangeMatch
	domains         internetDomainRules
	suffixes        internetDomainRules
	ipEndpoints     map[netip.AddrPort]InternetRangeMatch
	prefixes        map[netip.Prefix]InternetRangeMatch
	ipv4Lengths     []int
	ipv6Lengths     []int
}

func (index *InternetRangeIndex) ServiceRange(serviceID string) (empty, present bool) {
	empty, present = index.emptyScopes[serviceID]
	return empty, present
}

// NewInternetRangeIndex copies rule ownership into an immutable search index.
// Callers may share it across concurrent connections or replace it as a unit.
func NewInternetRangeIndex(manifests map[string]InternetRangeManifest) (*InternetRangeIndex, error) {
	// Exact domains have neither a port nor a slash. Count their slots
	// separately from suffixes. visitRules still validates every rule
	// and rejects duplicate ownership before publication.
	var domains, suffixes int
	for _, manifest := range manifests {
		for _, rule := range manifest.Rules {
			if strings.HasPrefix(string(rule), "+.") {
				suffixes++
			} else if !strings.ContainsAny(string(rule), ":/") {
				domains++
			}
		}
	}
	index := &InternetRangeIndex{
		emptyScopes:     make(map[string]bool),
		domainEndpoints: make(map[internetDomainEndpoint]InternetRangeMatch),
		domains:         newInternetDomainRules(domains),
		suffixes:        newInternetDomainRules(suffixes),
		ipEndpoints:     make(map[netip.AddrPort]InternetRangeMatch),
		prefixes:        make(map[netip.Prefix]InternetRangeMatch),
	}
	serviceIDs := make([]string, 0, len(manifests))
	for id := range manifests {
		serviceIDs = append(serviceIDs, id)
	}
	sort.Strings(serviceIDs)
	var ipv4Lengths [33]bool
	var ipv6Lengths [129]bool
	for _, id := range serviceIDs {
		if err := ValidateID(id); err != nil {
			return nil, err
		}
		err := manifests[id].visitRules(func(rule InternetRule, parsed internetRule) error {
			entry := InternetRangeMatch{ServiceID: id, Rule: rule}
			switch {
			case parsed.prefix.IsValid():
				if parsed.prefix.Addr().Is4() {
					ipv4Lengths[parsed.prefix.Bits()] = true
				} else {
					ipv6Lengths[parsed.prefix.Bits()] = true
				}
				return addInternetRangeRule(index.prefixes, parsed.prefix, entry)
			case parsed.address.IsValid():
				return addInternetRangeRule(index.ipEndpoints, netip.AddrPortFrom(parsed.address, parsed.port), entry)
			case parsed.suffix:
				return index.suffixes.add(parsed.host, entry)
			case parsed.port != 0:
				return addInternetRangeRule(index.domainEndpoints, internetDomainEndpoint{parsed.host, parsed.port}, entry)
			default:
				return index.domains.add(parsed.host, entry)
			}
		})
		if err != nil {
			return nil, fmt.Errorf("Service %q: %w", id, err)
		}
		index.emptyScopes[id] = len(manifests[id].Rules) == 0
	}
	index.ipv4Lengths = internetPrefixLengths(ipv4Lengths[:])
	index.ipv6Lengths = internetPrefixLengths(ipv6Lengths[:])
	return index, nil
}

func addInternetRangeRule[K comparable](rules map[K]InternetRangeMatch, key K, entry InternetRangeMatch) error {
	if owner, exists := rules[key]; exists {
		return &InternetRangeConflict{
			Rule: entry.Rule, OwnerServiceID: owner.ServiceID, RequestedServiceID: entry.ServiceID,
		}
	}
	rules[key] = entry
	return nil
}

func internetPrefixLengths(lengths []bool) []int {
	values := make([]int, 0, len(lengths))
	for bits := len(lengths) - 1; bits >= 0; bits-- {
		if lengths[bits] {
			values = append(values, bits)
		}
	}
	return values
}

func permitsRangeMatch(entry InternetRangeMatch, eligible func(string) bool) bool {
	return entry.ServiceID != "" && (eligible == nil || eligible(entry.ServiceID))
}

// Match takes the canonical original host and port of the new connection.
// Pass an eligibility predicate to restrict the search to this device's
// granted and enabled Services. An empty manifest has no matching key.
func (index *InternetRangeIndex) Match(host string, port uint16, eligible func(string) bool) (InternetRangeMatch, bool) {
	if port == 0 {
		return InternetRangeMatch{}, false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return index.matchIP(address, port, eligible)
	}
	if !canonicalRangeName(host) {
		return InternetRangeMatch{}, false
	}
	return index.matchDomain(host, port, eligible)
}

func (index *InternetRangeIndex) matchDomain(host string, port uint16, eligible func(string) bool) (InternetRangeMatch, bool) {
	if entry := index.domainEndpoints[internetDomainEndpoint{host, port}]; permitsRangeMatch(entry, eligible) {
		return entry, true
	}
	if _, entry := index.domains.find(host); permitsRangeMatch(entry, eligible) {
		return entry, true
	}
	for {
		if _, entry := index.suffixes.find(host); permitsRangeMatch(entry, eligible) {
			return entry, true
		}
		_, rest, ok := strings.Cut(host, ".")
		if !ok {
			return InternetRangeMatch{}, false
		}
		host = rest
	}
}

var ErrNoDefaultInternetExit = errors.New("no default Internet exit is enabled")

// InternetRangeSelection is a device's projection of its granted and enabled
// choices. It can be replaced without rebuilding the verified rule index.
type InternetRangeSelection struct {
	index     *InternetRangeIndex
	policies  map[string]string
	defaultID string
}

func (index *InternetRangeIndex) SelectServices(enabled map[string]string) (InternetRangeSelection, error) {
	selection := InternetRangeSelection{index: index, policies: make(map[string]string, len(enabled))}
	for serviceID, policyID := range enabled {
		empty, found := index.emptyScopes[serviceID]
		if !found || ValidateID(policyID) != nil {
			return InternetRangeSelection{}, errors.New("enabled Internet choice lacks a Policy or verified range")
		}
		if empty {
			if selection.defaultID != "" {
				return InternetRangeSelection{}, errors.New("only one Internet fallback may be enabled")
			}
			selection.defaultID = serviceID
		}
		selection.policies[serviceID] = policyID
	}
	return selection, nil
}

// Pick selects once for a new TCP connection or UDP session. The caller
// checks public Internet eligibility and actual target address separately.
// Route availability never changes the selected Service or Policy.
func (selection InternetRangeSelection) Pick(originalHost string, port uint16) (InternetRangeMatch, string, error) {
	host, address, err := normalizeRangeHost(originalHost)
	if err != nil || port == 0 || selection.index == nil {
		return InternetRangeMatch{}, "", errors.New("invalid Internet range connection input")
	}
	eligible := func(id string) bool { return selection.policies[id] != "" }
	var match InternetRangeMatch
	var found bool
	if address.IsValid() {
		match, found = selection.index.matchIP(address, port, eligible)
	} else {
		match, found = selection.index.matchDomain(host, port, eligible)
	}
	if found {
		return match, selection.policies[match.ServiceID], nil
	}
	if selection.defaultID == "" {
		return InternetRangeMatch{}, "", ErrNoDefaultInternetExit
	}
	return InternetRangeMatch{ServiceID: selection.defaultID}, selection.policies[selection.defaultID], nil
}

func (index *InternetRangeIndex) matchIP(address netip.Addr, port uint16, eligible func(string) bool) (InternetRangeMatch, bool) {
	if address.Zone() != "" {
		return InternetRangeMatch{}, false
	}
	address = address.Unmap()
	if entry := index.ipEndpoints[netip.AddrPortFrom(address, port)]; permitsRangeMatch(entry, eligible) {
		return entry, true
	}
	lengths := index.ipv6Lengths
	if address.Is4() {
		lengths = index.ipv4Lengths
	}
	for _, bits := range lengths {
		key := netip.PrefixFrom(address, bits).Masked()
		if entry := index.prefixes[key]; permitsRangeMatch(entry, eligible) {
			return entry, true
		}
	}
	return InternetRangeMatch{}, false
}
