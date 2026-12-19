package netops

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	rePeerName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$`)
	reIfaceName    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)
	reBotToken     = regexp.MustCompile(`^[0-9]{5,15}:[a-zA-Z0-9_-]{20,64}$`)
	reChatID       = regexp.MustCompile(`^-?[0-9]{4,20}$`)
	reRedactBot    = regexp.MustCompile(`/bot[0-9]{5,15}:[a-zA-Z0-9_-]+`)
	reRedactBearer = regexp.MustCompile(`(?i)Bearer\s+[a-zA-Z0-9._-]{12,}`)
	reRedactToken  = regexp.MustCompile(`wwg2://[a-zA-Z0-9_.-]+`)
	reRedactPriv   = regexp.MustCompile(`(?i)(PrivateKey|PresharedKey)\s*=\s*\S+`)
)

var extraBlockedNets []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"64:ff9b::/96",
		"100::/64",
		"2001:db8::/32",
		"2002::/16",
		"fc00::/7",
		"fe80::/10",
	}
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			extraBlockedNets = append(extraBlockedNets, n)
		}
	}
}

// ValidateIPv4 strictly accepts canonical dotted-quad IPv4 only (rejects "::ffff:1.2.3.4", whitespace, etc.).
func ValidateIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.To4().String() == s
}

func SanitizeSecrets(s string) string {
	s = reRedactBot.ReplaceAllString(s, "/bot***REDACTED***")
	s = reRedactBearer.ReplaceAllString(s, "Bearer ***REDACTED***")
	s = reRedactToken.ReplaceAllString(s, "wwg2://***REDACTED***")
	s = reRedactPriv.ReplaceAllString(s, "$1 = ***REDACTED***")
	return s
}

func SanitizeSingleLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	return TruncateUTF8(s, maxRunes)
}

func TruncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func ValidateHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func ValidateWGKey(s string) bool {
	if len(s) != 44 || strings.ContainsAny(s, "\r\n\t ") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func NormalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty CIDR")
	}
	if !strings.Contains(s, "/") {
		if !ValidateIPv4(s) {
			return "", errors.New("invalid IPv4 address")
		}
		return s + "/32", nil
	}
	ipPart, _, _ := strings.Cut(s, "/")
	if !ValidateIPv4(ipPart) {
		return "", errors.New("invalid IPv4 CIDR")
	}
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil || ip.To4() == nil {
		return "", errors.New("invalid IPv4 CIDR")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 8 || ones > 32 {
		return "", errors.New("CIDR prefix must be between /8 and /32")
	}
	return ipNet.String(), nil
}

func ValidateAllowedIPsList(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "0.0.0.0/0", nil
	}
	if raw == "@game" {
		return "@game", nil
	}
	if strings.ContainsAny(raw, "\r\n\t;=#[]") {
		return "", errors.New("allowed_ips contains illegal control or config characters")
	}
	parts := strings.Split(raw, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if item == "::/0" {
			cleaned = append(cleaned, "::/0")
			continue
		}
		if !strings.Contains(item, "/") {
			if !ValidateIPv4(item) {
				return "", fmt.Errorf("invalid IPv4 in allowed_ips: %q", item)
			}
			cleaned = append(cleaned, item+"/32")
			continue
		}
		ipPart, _, _ := strings.Cut(item, "/")
		if !ValidateIPv4(ipPart) {
			return "", fmt.Errorf("invalid IPv4 CIDR in allowed_ips: %q", item)
		}
		ip, ipNet, err := net.ParseCIDR(item)
		if err != nil || ip.To4() == nil {
			return "", fmt.Errorf("invalid IPv4 CIDR in allowed_ips: %q", item)
		}
		cleaned = append(cleaned, ipNet.String())
	}
	if len(cleaned) == 0 {
		return "0.0.0.0/0", nil
	}
	return strings.Join(cleaned, ", "), nil
}

func ValidatePort(p int) bool {
	return p >= 1 && p <= 65535
}

func ValidatePeerName(name string) bool {
	return rePeerName.MatchString(name)
}

func ValidateInterface(ifName string) bool {
	if strings.Contains(ifName, "..") {
		return false
	}
	return reIfaceName.MatchString(ifName)
}

func ValidateBotToken(tok string) bool {
	return reBotToken.MatchString(strings.TrimSpace(tok))
}

func ValidateChatID(id string) bool {
	return reChatID.MatchString(strings.TrimSpace(id))
}

func IsDisallowedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range extraBlockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func ValidateTelegramBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "https://api.telegram.org", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("TG API Base URL must be a valid https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Path, "..") {
		return "", errors.New("TG API Base URL must not contain credentials, query strings, fragments, or '..'")
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", errors.New("TG API Base URL must use standard HTTPS port 443")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", errors.New("local hostnames are not allowed in TG API Base URL")
	}
	if ip := net.ParseIP(host); ip != nil && IsDisallowedSSRFIP(ip) {
		return "", errors.New("private, CGNAT, or loopback IPs are not allowed in TG API Base URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

var (
	safeClientOnce sync.Once
	safeClientInst *http.Client
)

func SafeHTTPClient() *http.Client {
	safeClientOnce.Do(func() {
		dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       45 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("DNS resolution failed for %s", host)
				}
				var v4s, v6s []net.IP
				for _, ipAddr := range ips {
					if IsDisallowedSSRFIP(ipAddr.IP) {
						return nil, fmt.Errorf("blocked SSRF dial to non-public IP %s", ipAddr.IP.String())
					}
					if v4 := ipAddr.IP.To4(); v4 != nil {
						v4s = append(v4s, v4)
					} else {
						v6s = append(v6s, ipAddr.IP)
					}
				}
				ordered := append(v4s, v6s...)
				var lastErr error
				for _, ip := range ordered {
					conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if dErr == nil {
						return conn, nil
					}
					lastErr = dErr
				}
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, fmt.Errorf("no dialable public IPs for %s", host)
			},
		}
		safeClientInst = &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return safeClientInst
}
