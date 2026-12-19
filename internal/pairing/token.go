package pairing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var reTokenIface = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)

const TokenPrefix = "wwg2://"

type NodeTokenPayload struct {
	Version      int    `json:"v"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Secret       string `json:"secret"`
	CertFP       string `json:"fp"`
	WANInterface string `json:"wan"`
}

func isStrictIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.To4().String() == s
}

func EncodeNodeToken(p NodeTokenPayload) (string, error) {
	p.Version = 2
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(b64))
	csum := hex.EncodeToString(sum[:4])
	return fmt.Sprintf("%s%s.%s", TokenPrefix, b64, csum), nil
}

func DecodeNodeToken(token string) (*NodeTokenPayload, error) {
	t := strings.TrimSpace(token)
	if !strings.HasPrefix(t, TokenPrefix) {
		return nil, errors.New("invalid token prefix: expected wwg2://")
	}
	body := strings.TrimPrefix(t, TokenPrefix)
	parts := strings.Split(body, ".")
	if len(parts) != 2 {
		return nil, errors.New("invalid token format: missing checksum")
	}
	b64, csum := parts[0], parts[1]
	sum := sha256.Sum256([]byte(b64))
	expected := hex.EncodeToString(sum[:4])
	if !strings.EqualFold(csum, expected) {
		return nil, errors.New("token checksum mismatch: verify the token was copied completely")
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 payload: %w", err)
	}
	var p NodeTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("invalid token JSON: %w", err)
	}
	if p.Version != 2 || !isStrictIPv4(p.IP) || p.Port < 1 || p.Port > 65535 || len(p.Secret) < 16 || len(p.CertFP) != 64 {
		return nil, errors.New("token payload contains invalid fields")
	}
	if _, err := hex.DecodeString(p.CertFP); err != nil {
		return nil, errors.New("token cert fingerprint is not valid hex")
	}
	if p.WANInterface != "" && (strings.Contains(p.WANInterface, "..") || !reTokenIface.MatchString(p.WANInterface)) {
		return nil, errors.New("token wan interface name is invalid")
	}
	return &p, nil
}

// EnsureTLSCert generates/reuses an 800-day (Apple iOS/Safari 825-day compliant) ECDSA TLS cert for Master.
func EnsureTLSCert(certPath, keyPath, hostIP, commonName string) (string, error) {
	return EnsureTLSCertWithOpts(certPath, keyPath, hostIP, commonName, true, 800)
}

// EnsureTLSCertWithOpts validates NotBefore AND NotAfter (handles NTP backward clock jumps),
// optionally preserves pinned Node certificates across IP changes (requireHostIP=false),
// and stages both temp files before rename so ENOSPC never leaves mismatched key/cert pairs.
func EnsureTLSCertWithOpts(certPath, keyPath, hostIP, commonName string, requireHostIP bool, validDays int) (string, error) {
	if commonName == "" {
		commonName = "localhost"
	}
	if validDays < 60 {
		validDays = 800
	}
	prevKeyBytes, _ := os.ReadFile(keyPath)
	var existingFP string
	var existingUsable bool
	if _, pairErr := tls.LoadX509KeyPair(certPath, keyPath); pairErr == nil {
		if certBytes, err := os.ReadFile(certPath); err == nil {
			block, _ := pem.Decode(certBytes)
			if block != nil {
				if parsed, pErr := x509.ParseCertificate(block.Bytes); pErr == nil {
					sum := sha256.Sum256(block.Bytes)
					existingFP = hex.EncodeToString(sum[:])
					now := time.Now()
					existingUsable = !now.Before(parsed.NotBefore) && now.Before(parsed.NotAfter)
					validTime := existingUsable && now.Add(30*24*time.Hour).Before(parsed.NotAfter)
					hasHostIP := !requireHostIP || hostIP == ""
					if requireHostIP {
						if target := net.ParseIP(hostIP); target != nil {
							for _, ip := range parsed.IPAddresses {
								if ip.Equal(target) {
									hasHostIP = true
									break
								}
							}
						}
					}
					if validTime && hasHostIP {
						return existingFP, nil
					}
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(hostIP); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"))

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", err
	}

	var certBuf bytes.Buffer
	if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", err
	}
	var keyBuf bytes.Buffer
	if err := pem.Encode(&keyBuf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return "", err
	}

	// Stage BOTH temp files (write+chmod+fsync) BEFORE renaming either file so ENOSPC never leaves mismatched key/cert!
	stageTemp := func(target string, data []byte, perm os.FileMode) (string, error) {
		f, err := os.CreateTemp(filepath.Dir(target), ".wwg-tls-*")
		if err != nil {
			return "", err
		}
		tmp := f.Name()
		if err := f.Chmod(perm); err != nil {
			_ = f.Close(); _ = os.Remove(tmp); return "", err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close(); _ = os.Remove(tmp); return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close(); _ = os.Remove(tmp); return "", err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp); return "", err
		}
		return tmp, nil
	}
	fallbackIfUsable := func(origErr error) (string, error) {
		if existingUsable && existingFP != "" {
			log.Printf("[TLS] WARNING: could not persist regenerated cert/key (%v); keeping existing valid keypair", origErr)
			return existingFP, nil
		}
		return "", origErr
	}

	tmpKey, err := stageTemp(keyPath, keyBuf.Bytes(), 0600)
	if err != nil {
		return fallbackIfUsable(err)
	}
	tmpCert, err := stageTemp(certPath, certBuf.Bytes(), 0644)
	if err != nil {
		_ = os.Remove(tmpKey)
		return fallbackIfUsable(err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpKey)
		_ = os.Remove(tmpCert)
		return fallbackIfUsable(err)
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		if len(prevKeyBytes) > 0 {
			if restoreTmp, rErr := stageTemp(keyPath, prevKeyBytes, 0600); rErr == nil {
				_ = os.Rename(restoreTmp, keyPath)
			}
		}
		return "", err
	}
	if df, dErr := os.Open(filepath.Dir(certPath)); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	sum := sha256.Sum256(derBytes)
	return hex.EncodeToString(sum[:]), nil
}
