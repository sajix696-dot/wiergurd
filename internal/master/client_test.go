package master

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ww-game-panel/internal/config"
)

func TestNodeClientTLS13PinningExpiryTimeoutAndRedirectBlock(t *testing.T) {
	var unauthHits atomic.Int32
	var slowHits atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/redirect" {
			http.Redirect(w, r, "https://127.0.0.1/evil", http.StatusFound)
			return
		}
		if r.URL.Path == "/agent/slow" {
			slowHits.Add(1)
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-secret-1234567890" {
			unauthHits.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	defer ts.Close()

	cert := ts.Certificate()
	sum := sha256.Sum256(cert.Raw)
	goodFP := hex.EncodeToString(sum[:])

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// 1. Valid pinned TLS 1.3 succeeds
	ncGood := NewNodeClient(config.NodeConfig{
		IP: host, Port: port, Secret: "test-secret-1234567890", CertFP: goodFP,
	})
	defer ncGood.Close()
	if h, err := ncGood.Health(context.Background()); err != nil || h["ok"] != true {
		t.Fatalf("expected pinned TLS 1.3 Health() to succeed, got h=%v err=%v", h, err)
	}

	// 2. 401 MUST NOT be retried
	ncWrongSec := NewNodeClient(config.NodeConfig{
		IP: host, Port: port, Secret: "wrong-secret-00000000", CertFP: goodFP,
	})
	defer ncWrongSec.Close()
	if _, err := ncWrongSec.Health(context.Background()); err == nil {
		t.Fatal("expected 401 error")
	}
	if unauthHits.Load() != 1 {
		t.Fatalf("expected exactly 1 attempt on 401 (no retry), got %d", unauthHits.Load())
	}

	// 3. Timeout MUST NOT be retried even when retries=1
	if err := ncGood.doJSON(context.Background(), 80*time.Millisecond, http.MethodGet, "/agent/slow", nil, nil, 1); err == nil {
		t.Fatal("expected timeout error on /agent/slow")
	}
	if slowHits.Load() != 1 {
		t.Fatalf("expected exactly 1 attempt on timeout (no retry), got %d", slowHits.Load())
	}

	// 4. Wrong fingerprint MUST fail TLS handshake
	ncBadFP := NewNodeClient(config.NodeConfig{
		IP: host, Port: port, Secret: "test-secret-1234567890", CertFP: strings.Repeat("0", 64),
	})
	defer ncBadFP.Close()
	if _, err := ncBadFP.Health(context.Background()); err == nil {
		t.Fatal("expected TLS fingerprint mismatch error")
	}

	// 5. Redirects MUST NOT be followed
	if err := ncGood.doJSON(context.Background(), 5*time.Second, http.MethodGet, "/agent/redirect", nil, nil, 0); err == nil {
		t.Fatal("expected error on 302 redirect response")
	}

	// 6. Expired TLS certificate MUST be rejected even with matching fingerprint!
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	expSum := sha256.Sum256(der)
	expFP := hex.EncodeToString(expSum[:])

	tsExp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	tsExp.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	tsExp.StartTLS()
	defer tsExp.Close()
	ehost, eportStr, _ := net.SplitHostPort(tsExp.Listener.Addr().String())
	eport, _ := strconv.Atoi(eportStr)
	ncExp := NewNodeClient(config.NodeConfig{IP: ehost, Port: eport, Secret: "test-secret-1234567890", CertFP: expFP})
	defer ncExp.Close()
	if _, err := ncExp.Health(context.Background()); err == nil {
		t.Fatal("expected expired TLS certificate to be rejected even when pinned fingerprint matches")
	}
}
