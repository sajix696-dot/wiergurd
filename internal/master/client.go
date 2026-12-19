package master

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/netops"
)

type httpStatusError struct {
	code int
	msg  string
}

func (e *httpStatusError) Error() string { return e.msg }

type sanitizedErr struct {
	msg string
	err error
}

func (e *sanitizedErr) Error() string { return e.msg }
func (e *sanitizedErr) Unwrap() error { return e.err }

type NodeClient struct {
	node      config.NodeConfig
	transport *http.Transport
	http      *http.Client
	lastUsed  time.Time
}

type NodeClientPool struct {
	mu      sync.Mutex
	clients map[string]*NodeClient
}

func NewNodeClientPool() *NodeClientPool {
	return &NodeClientPool{clients: make(map[string]*NodeClient)}
}

func poolKey(n config.NodeConfig) string {
	return fmt.Sprintf("%s:%d|%s|%s", n.IP, n.Port, n.CertFP, n.Secret)
}

// Get uses deterministic LRU eviction (never randomly evicts the currently active Exit Node).
func (p *NodeClientPool) Get(n config.NodeConfig) *NodeClient {
	k := poolKey(n)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if existing, ok := p.clients[k]; ok {
		existing.lastUsed = now
		return existing
	}
	if len(p.clients) >= 32 {
		var oldestK string
		var oldestT time.Time
		for ck, c := range p.clients {
			if oldestK == "" || c.lastUsed.Before(oldestT) {
				oldestK = ck
				oldestT = c.lastUsed
			}
		}
		if oldestK != "" {
			p.clients[oldestK].Close()
			delete(p.clients, oldestK)
		}
	}
	c := NewNodeClient(n)
	c.lastUsed = now
	p.clients[k] = c
	return c
}

func (p *NodeClientPool) Remove(n config.NodeConfig) {
	k := poolKey(n)
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[k]; ok {
		c.Close()
		delete(p.clients, k)
	}
}

func (p *NodeClientPool) CloseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, c := range p.clients {
		c.Close()
		delete(p.clients, k)
	}
}

func NewNodeClient(n config.NodeConfig) *NodeClient {
	expectedFP := strings.ToLower(strings.TrimSpace(n.CertFP))
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       45 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 130 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // Strictly verified below via SHA-256 fingerprint + NotBefore/NotAfter check
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("node presented no TLS certificate")
				}
				cert, err := x509.ParseCertificate(rawCerts[0])
				if err != nil {
					return errors.New("node presented invalid X.509 certificate")
				}
				now := time.Now()
				if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
					return errors.New("node TLS certificate is expired or not yet valid")
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(got), []byte(expectedFP)) != 1 {
					return errors.New("node TLS certificate fingerprint mismatch")
				}
				return nil
			},
		},
	}
	return &NodeClient{
		node:      n,
		transport: tr,
		http: &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *NodeClient) Close() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// doJSON retries ONLY idempotent GET requests on transient transport errors (never retries POST, 4xx, or TLS mismatch!).
func (c *NodeClient) doJSON(parent context.Context, timeout time.Duration, method, path string, reqBody interface{}, out interface{}, retries int) error {
	var bodyBytes []byte
	if reqBody != nil {
		var err error
		bodyBytes, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	if method != http.MethodGet {
		retries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			select {
			case <-parent.Done():
				return parent.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		err := c.doJSONOnce(parent, timeout, method, path, bodyBytes, out)
		if err == nil {
			return nil
		}
		lastErr = err
		// Never retry HTTP status errors, TLS verification errors, or timeouts (avoids 8s hang on dead node)
		var statusErr *httpStatusError
		var netErr net.Error
		if errors.As(err, &statusErr) ||
			errors.Is(err, context.DeadlineExceeded) ||
			(errors.As(err, &netErr) && netErr.Timeout()) ||
			strings.Contains(err.Error(), "deadline exceeded") ||
			strings.Contains(err.Error(), "TLS certificate") ||
			parent.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (c *NodeClient) doJSONOnce(parent context.Context, timeout time.Duration, method, path string, bodyBytes []byte, out interface{}) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	targetURL := fmt.Sprintf("https://%s:%d%s", c.node.IP, c.node.Port, path)
	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.node.Secret)
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &sanitizedErr{msg: netops.SanitizeSecrets(err.Error()), err: err}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errObj map[string]string
		if json.Unmarshal(raw, &errObj) == nil && errObj["error"] != "" {
			return &httpStatusError{
				code: resp.StatusCode,
				msg:  fmt.Sprintf("node error (%d): %s", resp.StatusCode, netops.SanitizeSecrets(errObj["error"])),
			}
		}
		return &httpStatusError{
			code: resp.StatusCode,
			msg:  fmt.Sprintf("node HTTP %d: %s", resp.StatusCode, netops.SanitizeSecrets(strings.TrimSpace(string(raw)))),
		}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *NodeClient) Health(ctx context.Context) (map[string]interface{}, error) {
	var out map[string]interface{}
	err := c.doJSON(ctx, 4*time.Second, http.MethodGet, "/agent/health", nil, &out, 1)
	return out, err
}

func (c *NodeClient) Probe(ctx context.Context, targetIP string) (map[string]interface{}, error) {
	var out map[string]interface{}
	err := c.doJSON(ctx, 38*time.Second, http.MethodPost, "/agent/probe", map[string]string{"target_ip": targetIP}, &out, 0)
	return out, err
}

func (c *NodeClient) Deploy(ctx context.Context, engine string, tun config.TunnelConfig, turkeyIP string) (map[string]interface{}, error) {
	tun.AWG.IranPriv = ""
	tun.InnerWG.IranPriv = ""
	var out map[string]interface{}
	payload := map[string]interface{}{
		"engine":    engine,
		"tunnel":    tun,
		"turkey_ip": turkeyIP,
	}
	err := c.doJSON(ctx, 120*time.Second, http.MethodPost, "/agent/deploy", payload, &out, 0)
	return out, err
}

func (c *NodeClient) Rollback(ctx context.Context) error {
	return c.doJSON(ctx, 55*time.Second, http.MethodPost, "/agent/rollback", nil, nil, 0)
}

func (c *NodeClient) Restart(ctx context.Context) error {
	return c.doJSON(ctx, 35*time.Second, http.MethodPost, "/agent/restart", nil, nil, 0)
}

func (c *NodeClient) Stop(ctx context.Context) error {
	return c.doJSON(ctx, 20*time.Second, http.MethodPost, "/agent/stop", nil, nil, 0)
}

func (c *NodeClient) RotateSecret(ctx context.Context) (string, error) {
	var out struct {
		Secret string `json:"secret"`
	}
	if err := c.doJSON(ctx, 10*time.Second, http.MethodPost, "/agent/rotate-secret", nil, &out, 0); err != nil {
		return "", err
	}
	if len(out.Secret) < 16 {
		return "", errors.New("node returned invalid secret")
	}
	return out.Secret, nil
}

func (c *NodeClient) SendTelegramRelay(ctx context.Context, botToken, chatID, text string) error {
	return c.doJSON(ctx, 8*time.Second, http.MethodPost, "/agent/telegram", map[string]string{
		"bot_token": botToken,
		"chat_id":   chatID,
		"text":      text,
	}, nil, 0)
}

func (c *NodeClient) Logs(ctx context.Context) (map[string]string, error) {
	var out map[string]string
	err := c.doJSON(ctx, 8*time.Second, http.MethodGet, "/agent/logs", nil, &out, 1)
	return out, err
}
