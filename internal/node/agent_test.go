package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ww-game-panel/internal/config"
)

func setupTestAgent(t *testing.T) (*Agent, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	st, _, err := config.LoadOrInit(dir, "node")
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	ag := NewAgent(st, "v3.6.0-test", dir, dir)
	return ag, ag.Handler(), st.Snapshot().NodeSecret
}

func TestAgentDualSecretRotationRollbackAndRateLimit(t *testing.T) {
	_, h, secret := setupTestAgent(t)

	// 1. /agent/health works with initial secret
	req := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /agent/health, got %d", rr.Code)
	}

	// 2. /agent/rollback returns 400 cleanly when no previous tunnel exists
	rbReq := httptest.NewRequest(http.MethodPost, "/agent/rollback", nil)
	rbReq.Header.Set("Authorization", "Bearer "+secret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rbReq)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /agent/rollback without PrevTunnel, got %d", rr.Code)
	}

	// 3. /agent/rotate-secret keeps old secret valid until NEW secret authenticates (zero lockout on packet loss!)
	rotReq := httptest.NewRequest(http.MethodPost, "/agent/rotate-secret", nil)
	rotReq.Header.Set("Authorization", "Bearer "+secret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rotReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on rotate-secret, got %d", rr.Code)
	}
	var rotResp map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &rotResp)
	newSec, _ := rotResp["secret"].(string)
	if len(newSec) < 32 || newSec == secret {
		t.Fatalf("expected distinct new secret, got %q", newSec)
	}

	// Retrying /agent/rotate-secret with OLD secret (simulated dropped response) MUST keep original PrevNodeSecret valid!
	rotRetry := httptest.NewRequest(http.MethodPost, "/agent/rotate-secret", nil)
	rotRetry.Header.Set("Authorization", "Bearer "+secret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rotRetry)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on retry rotate-secret, got %d", rr.Code)
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &rotResp)
	newSec, _ = rotResp["secret"].(string)

	// Old secret STILL works before new secret is confirmed
	reqOld1 := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
	reqOld1.Header.Set("Authorization", "Bearer "+secret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqOld1)
	if rr.Code != http.StatusOK {
		t.Fatalf("old secret should remain accepted during grace window, got %d", rr.Code)
	}

	// Authenticating with NEW secret retires PrevNodeSecret immediately
	reqNew := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
	reqNew.Header.Set("Authorization", "Bearer "+newSec)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqNew)
	if rr.Code != http.StatusOK {
		t.Fatalf("new secret should succeed 200, got %d", rr.Code)
	}

	// Now old secret MUST fail 401
	reqOld2 := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
	reqOld2.Header.Set("Authorization", "Bearer "+secret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqOld2)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("old secret must fail 401 once new secret is confirmed, got %d", rr.Code)
	}

	// 4. 10 bad auth attempts trigger 429
	for i := 0; i < 10; i++ {
		bad := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
		bad.RemoteAddr = "198.51.100.77:9999"
		bad.Header.Set("Authorization", "Bearer wrong")
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, bad)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("bad attempt %d: expected 401, got %d", i+1, rr.Code)
		}
	}
	blocked := httptest.NewRequest(http.MethodGet, "/agent/health", nil)
	blocked.RemoteAddr = "198.51.100.77:9999"
	blocked.Header.Set("Authorization", "Bearer "+newSec)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, blocked)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 10 bad auth attempts, got %d", rr.Code)
	}
}

func TestValidateNodeDeployReq(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(make([]byte, 32))
	validWW := DeployRequest{
		Engine:   "waterwall-ping",
		TurkeyIP: "203.0.113.2",
		Tunnel: config.TunnelConfig{
			IranIP:   "198.51.100.1",
			TunDev:   "ww0",
			RouteDev: "wgtun0",
			TunTrIP:  "10.200.0.1",
			TunIrIP:  "10.200.0.2",
			TunMTU:   1380,
			WGSubnet: "10.100.0.0/22",
			InnerWG: config.InnerWGParams{
				Dev: "wgtun0", Port: 51821, MTU: 1300, PSK: k,
				TunTrIP: "10.201.0.1", TunIrIP: "10.201.0.2",
				TurkeyPriv: k, IranPub: k,
			},
		},
	}
	if err := validateNodeDeployReq(validWW); err != nil {
		t.Fatalf("expected valid payload, got: %v", err)
	}
	badMapped := validWW
	badMapped.Tunnel.IranIP = "::ffff:198.51.100.1"
	if err := validateNodeDeployReq(badMapped); err == nil {
		t.Fatal("expected rejection for IPv4-mapped IPv6 IranIP")
	}

	// Trailing JSON junk on /agent/probe must be rejected
	_, h, secret := setupTestAgent(t)
	junk := httptest.NewRequest(http.MethodPost, "/agent/probe", bytes.NewBufferString(`{"target_ip":"1.1.1.1"}{"extra":1}`))
	junk.Header.Set("Authorization", "Bearer "+secret)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, junk)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON, got %d", rr.Code)
	}
	// Loopback / metadata SSRF targets on /agent/probe MUST be rejected
	for _, ssrfIP := range []string{"127.0.0.1", "169.254.169.254"} {
		ssrfReq := httptest.NewRequest(http.MethodPost, "/agent/probe", bytes.NewBufferString(`{"target_ip":"`+ssrfIP+`"}`))
		ssrfReq.Header.Set("Authorization", "Bearer "+secret)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, ssrfReq)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 SSRF block for %s, got %d", ssrfIP, rr.Code)
		}
	}
}
