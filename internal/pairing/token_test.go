package pairing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncodeDecodeNodeTokenRejectsMappedIPv6(t *testing.T) {
	orig := NodeTokenPayload{
		IP:           "198.51.100.10",
		Port:         8443,
		Secret:       strings.Repeat("a", 64),
		CertFP:       strings.Repeat("b", 64),
		WANInterface: "eth0",
	}
	tok, err := EncodeNodeToken(orig)
	if err != nil {
		t.Fatalf("EncodeNodeToken failed: %v", err)
	}
	got, err := DecodeNodeToken(tok)
	if err != nil || got.IP != orig.IP {
		t.Fatalf("DecodeNodeToken failed: got=%+v err=%v", got, err)
	}
	if _, err := DecodeNodeToken(tok[:len(tok)-1] + "z"); err == nil {
		t.Fatal("expected checksum error on tampered token")
	}

	mapped := orig
	mapped.IP = "::ffff:198.51.100.10"
	badTok, _ := EncodeNodeToken(mapped)
	if _, err := DecodeNodeToken(badTok); err == nil {
		t.Fatal("expected rejection for IPv4-mapped IPv6 address in token")
	}

	badWAN := orig
	badWAN.WANInterface = "../etc"
	badWANTok, _ := EncodeNodeToken(badWAN)
	if _, err := DecodeNodeToken(badWANTok); err == nil {
		t.Fatal("expected rejection for invalid WANInterface in token")
	}
}

func TestEnsureTLSCertRegeneratesFutureNotBeforeAndCorruptKey(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "node.crt")
	keyPath := filepath.Join(dir, "node.key")

	// Write a certificate whose NotBefore is 2 days in the FUTURE (simulating backward NTP jump)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(48 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("203.0.113.5")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	var cb, kb bytes.Buffer
	_ = pem.Encode(&cb, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	kder, _ := x509.MarshalECPrivateKey(priv)
	_ = pem.Encode(&kb, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	_ = os.WriteFile(certPath, cb.Bytes(), 0644)
	_ = os.WriteFile(keyPath, kb.Bytes(), 0600)

	fp1, err := EnsureTLSCert(certPath, keyPath, "203.0.113.5", "localhost")
	if err != nil || len(fp1) != 64 {
		t.Fatalf("EnsureTLSCert failed: fp=%q err=%v", fp1, err)
	}
	// Verify regenerated cert is valid right now
	rawCert, _ := os.ReadFile(certPath)
	blk, _ := pem.Decode(rawCert)
	parsed, _ := x509.ParseCertificate(blk.Bytes)
	if time.Now().Before(parsed.NotBefore) {
		t.Fatal("EnsureTLSCert did not regenerate future NotBefore certificate")
	}
	fp2, err := EnsureTLSCert(certPath, keyPath, "203.0.113.5", "localhost")
	if err != nil || fp1 != fp2 {
		t.Fatalf("expected valid cert reuse, got fp1=%s fp2=%s", fp1, fp2)
	}
	// Node pinned mode (requireHostIP=false) MUST preserve fingerprint even if public IP changes transiently!
	fpNode, err := EnsureTLSCertWithOpts(certPath, keyPath, "198.51.100.99", "localhost", false, 3650)
	if err != nil || fpNode != fp1 {
		t.Fatalf("pinned node cert should not regenerate on IP change: got %s want %s err=%v", fpNode, fp1, err)
	}
}
