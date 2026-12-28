package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// InternetRule is the canonical key of a rule within a Loom network.
type InternetRule string

type internetRule struct {
	host    string
	port    uint16
	suffix  bool
	prefix  netip.Prefix
	address netip.Addr
}

var registrationIDNA = idna.New(idna.ValidateForRegistration())

func canonicalRangeName(name string) bool {
	if !CanonicalHost(name) || strings.Contains(name, ":") {
		return false
	}
	// Keep numeric address aliases out of the DNS namespace.
	numeric := true
	for rest := name; numeric && rest != ""; {
		label, next, _ := strings.Cut(rest, ".")
		rest = next
		// Avoid allocating a parse error for the usual DNS label.
		if label[0] < '0' || label[0] > '9' {
			numeric = false
			break
		}
		base := 10
		if strings.HasPrefix(label, "0x") {
			label = label[2:]
			base = 16
		}
		if _, err := strconv.ParseUint(label, base, 64); err != nil {
			numeric = false
		}
	}
	if numeric {
		return false
	}
	// Plain ASCII labels are already checked by CanonicalHost. IDNA also
	// validates A-labels and the reserved hyphen positions.
	if !strings.Contains(name, "--") {
		return true
	}
	ascii, err := registrationIDNA.ToASCII(name)
	return err == nil && ascii == name
}

func normalizeRangeHost(raw string) (string, netip.Addr, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", netip.Addr{}, errors.New("Internet range address has a zone")
		}
		addr = addr.Unmap()
		return addr.String(), addr, nil
	}
	if canonicalRangeName(raw) {
		return raw, netip.Addr{}, nil
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	ascii = strings.TrimSuffix(ascii, ".")
	if err != nil || !canonicalRangeName(ascii) {
		return "", netip.Addr{}, errors.New("invalid Internet range host")
	}
	return ascii, netip.Addr{}, nil
}

// NormalizeInternetTarget converts a connection's original host to the
// matching identity. Callers retain the ordinary internet boundary checks.
func NormalizeInternetTarget(host string) (string, error) {
	canonical, _, err := normalizeRangeHost(host)
	return canonical, err
}

// NormalizeInternetRule is for editing and import. The canonical decoder uses
// Validate and rejects aliases rather than normalizing a signed value.
func NormalizeInternetRule(input string) (InternetRule, error) {
	if strings.Contains(input, "://") {
		value, err := url.Parse(input)
		if err != nil || value.User != nil || value.Host == "" ||
			value.Scheme != "http" && value.Scheme != "https" ||
			strings.HasSuffix(value.Host, ":") || strings.Contains(input, "#") {
			return "", errors.New("Internet range URL needs an HTTP or HTTPS host and valid port")
		}
		port := value.Port()
		if port == "" {
			port = "80"
			if value.Scheme == "https" {
				port = "443"
			}
		}
		return normalizeInternetEndpoint(value.Hostname(), port, strings.HasPrefix(value.Host, "["))
	}
	if suffix, ok := strings.CutPrefix(input, "+."); ok {
		host, addr, err := normalizeRangeHost(suffix)
		if err != nil || addr.IsValid() {
			return "", errors.New("Internet range suffix needs a DNS name")
		}
		return InternetRule("+." + host), nil
	}
	if strings.Contains(input, "/") {
		prefix, err := netip.ParsePrefix(input)
		if err != nil {
			return "", errors.New("invalid Internet range prefix")
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", errors.New("mapped IPv4 prefix crosses address families")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return InternetRule(prefix.Masked().String()), nil
	}
	if host, port, err := net.SplitHostPort(input); err == nil {
		return normalizeInternetEndpoint(host, port, strings.HasPrefix(input, "["))
	}
	host, addr, err := normalizeRangeHost(input)
	if err != nil {
		return "", err
	}
	if addr.IsValid() {
		return InternetRule(netip.PrefixFrom(addr, addr.BitLen()).String()), nil
	}
	return InternetRule(host), nil
}

func normalizeInternetEndpoint(host, port string, bracketed bool) (InternetRule, error) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || bracketed != strings.Contains(host, ":") {
		return "", errors.New("invalid Internet range endpoint")
	}
	host, _, err = normalizeRangeHost(host)
	if err != nil {
		return "", err
	}
	return InternetRule(net.JoinHostPort(host, strconv.FormatUint(number, 10))), nil
}

func parseInternetRule(rule InternetRule) (internetRule, error) {
	text := string(rule)
	if name, ok := strings.CutPrefix(text, "+."); ok && canonicalRangeName(name) {
		return internetRule{host: name, suffix: true}, nil
	}
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err == nil && !prefix.Addr().Is4In6() && prefix.Masked().String() == text {
			return internetRule{prefix: prefix}, nil
		}
		return internetRule{}, errors.New("noncanonical Internet range prefix")
	}
	if !strings.Contains(text, ":") && canonicalRangeName(text) {
		return internetRule{host: text}, nil
	}
	if host, port, err := net.SplitHostPort(text); err == nil {
		number, err := strconv.ParseUint(port, 10, 16)
		if err == nil && number > 0 && net.JoinHostPort(host, strconv.FormatUint(number, 10)) == text {
			if address, err := netip.ParseAddr(host); err == nil && CanonicalHost(host) {
				return internetRule{address: address, port: uint16(number)}, nil
			}
			if canonicalRangeName(host) {
				return internetRule{host: host, port: uint16(number)}, nil
			}
		}
		return internetRule{}, errors.New("noncanonical Internet range endpoint")
	}
	return internetRule{}, errors.New("noncanonical Internet range rule")
}

func (rule InternetRule) Validate() error {
	_, err := parseInternetRule(rule)
	return err
}

type InternetRangeManifest struct {
	Rules  []InternetRule `json:"rules"`
	Schema int            `json:"schema"`
}

func (manifest InternetRangeManifest) Validate() error {
	return manifest.visitRules(nil)
}

func (manifest InternetRangeManifest) visitRules(visit func(InternetRule, internetRule) error) error {
	if manifest.Schema != Schema || manifest.Rules == nil {
		return errors.New("Internet range requires a schema-3 manifest and explicit rules")
	}
	for i, rule := range manifest.Rules {
		parsed, err := parseInternetRule(rule)
		if err != nil {
			return fmt.Errorf("Internet range rule %d: %w", i+1, err)
		}
		if i > 0 && manifest.Rules[i-1] >= rule {
			return errors.New("Internet range rules must be uniquely sorted")
		}
		if visit != nil {
			if err := visit(rule, parsed); err != nil {
				return err
			}
		}
	}
	return nil
}

// AllowsAuto is true only for the single-endpoint range shape. Use it after
// verifying the manifest and its authenticated digest.
func (manifest InternetRangeManifest) AllowsAuto() bool {
	if len(manifest.Rules) != 1 {
		return false
	}
	rule, err := parseInternetRule(manifest.Rules[0])
	return err == nil && rule.port != 0
}
