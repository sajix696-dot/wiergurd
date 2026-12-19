package master

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"ww-game-panel/internal/config"
)

func setupTestServer(t *testing.T, trustProxy bool) (*Server, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	store, _, err := config.LoadOrInit(dir, "master")
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if err := store.Update(func(s *config.State) error {
		s.AdminUser = "admin"
		s.PasswordHash = config.HashPassword("StrongPass!123")
		s.Tunnel.IranIP = "198.51.100.1"
		s.Tunnel.IranWAN = "ens3"
		s.Nodes = []config.NodeConfig{{
			ID: "n1", Enabled: true, Name: "TR-1", IP: "203.0.113.5", Port: 8443,
			Secret: "0123456789abcdef0123456789abcdef",
		}}
		s.ActiveNodeID = "n1"
		s.Watchdog.TGChatID = "123456789"
		return nil
	}); err != nil {
		t.Fatalf("store.Update: %v", err)
	}
	srv := NewServer(store, dir, dir, trustProxy)
	h, err := srv.Handler("/p-test")
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	return srv, h, store.Snapshot().APIKey
}

func doLogin(t *testing.T, h http.Handler, remoteAddr, xff, xri, proto, user, pass string) (*httptest.ResponseRecorder, *http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest(http.MethodPost, "/p-test/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	if xri != "" {
		req.Header.Set("X-Real-IP", xri)
	}
	if proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	var cookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == "wwg_session" {
			cookie = c
		}
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	csrf, _ := resp["csrf_token"].(string)
	return rr, cookie, csrf
}

func TestAuthCSRFLeastPrivilegeBillingOverflowAndBackupPOSTOnly(t *testing.T) {
	_, h, apiKey := setupTestServer(t, false)

	// 1. Neutral 404 on root without CSP fingerprinting
	rrRoot := httptest.NewRecorder()
	h.ServeHTTP(rrRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if rrRoot.Code != http.StatusNotFound || rrRoot.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("expected neutral 404 without CSP on root, got code=%d", rrRoot.Code)
	}

	// 2. X-API-Key overview MUST filter out admin fields & set Cache-Control: no-store
	reqOv := httptest.NewRequest(http.MethodGet, "/p-test/api/overview", nil)
	reqOv.Header.Set("X-API-Key", apiKey)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqOv)
	if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") == "" {
		t.Fatalf("expected 200 with no-store for X-API-Key overview, got code=%d", rr.Code)
	}
	var ovResp map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &ovResp)
	for _, forbidden := range []string{"nodes", "node", "base_path", "watchdog_config"} {
		if _, exists := ovResp[forbidden]; exists {
			t.Fatalf("X-API-Key /api/overview leaked admin field %q", forbidden)
		}
	}

	// 3. X-API-Key MUST be rejected (401) on admin-only endpoints
	for _, adminPath := range []string{"/p-test/api/tunnel/deploy", "/p-test/api/tunnel/stop", "/p-test/api/restore", "/p-test/api/backup"} {
		reqBlocked := httptest.NewRequest(http.MethodPost, adminPath, bytes.NewBufferString(`{}`))
		reqBlocked.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, reqBlocked)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("X-API-Key MUST be rejected on %s, got %d", adminPath, rr.Code)
		}
	}

	// 3b. Manual-disabled peer MUST stay disabled when expiry is extended without explicit enable:true
	{
		createReq := httptest.NewRequest(http.MethodPost, "/p-test/api/peers", bytes.NewBufferString(`{"name":"p_man1","limit_gb":10,"expire_days":30}`))
		createReq.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, createReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("peer create failed: %d (%s)", rr.Code, rr.Body.String())
		}
		var cr struct {
			Peer struct {
				ID string `json:"id"`
			} `json:"peer"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &cr)
		// Manually disable peer
		togReq := httptest.NewRequest(http.MethodPost, "/p-test/api/peers/toggle", bytes.NewBufferString(`{"id":"`+cr.Peer.ID+`"}`))
		togReq.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, togReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("peer toggle failed: %d", rr.Code)
		}
		// Extend expiry without enable:true -> MUST remain disabled!
		extReq := httptest.NewRequest(http.MethodPost, "/p-test/api/peers/update", bytes.NewBufferString(`{"id":"`+cr.Peer.ID+`","extend_days":15}`))
		extReq.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, extReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("peer update failed: %d", rr.Code)
		}
		getReq := httptest.NewRequest(http.MethodGet, "/p-test/api/peers?id="+cr.Peer.ID, nil)
		getReq.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, getReq)
		var gr struct {
			Peers []struct {
				Enabled bool `json:"enabled"`
			} `json:"peers"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &gr)
		if len(gr.Peers) != 1 || gr.Peers[0].Enabled {
			t.Fatalf("manually disabled peer was silently re-enabled on extend_days: %+v", gr.Peers)
		}
	}

	// 4. Reject negative AND overflow (1e20) limit_gb and negative expire_days
	for _, payload := range []string{
		`{"name":"p_neg1","limit_gb":-5,"expire_days":30}`,
		`{"name":"p_ovr1","limit_gb":1e20,"expire_days":30}`,
		`{"name":"p_neg2","limit_gb":10,"expire_days":-1}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/p-test/api/peers", bytes.NewBufferString(payload))
		req.Header.Set("X-API-Key", apiKey)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid billing input %s, got %d", payload, rr.Code)
		}
	}

	// 5. Reject empty Content-Type on /api/login
	reqNoCT := httptest.NewRequest(http.MethodPost, "/p-test/api/login", bytes.NewBufferString(`{"username":"admin","password":"x"}`))
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqNoCT)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for empty Content-Type on login, got %d", rr.Code)
	}

	// 6. Valid login -> missing CSRF rejected 403 -> GET /api/backup rejected 405
	rr, cookie, _ := doLogin(t, h, "203.0.113.10:5555", "", "", "", "admin", "StrongPass!123")
	if rr.Code != http.StatusOK || cookie == nil {
		t.Fatalf("login failed: %d", rr.Code)
	}
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/p-test/api/logout", nil)
	reqNoCSRF.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqNoCSRF)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", rr.Code)
	}
	reqGetBk := httptest.NewRequest(http.MethodGet, "/p-test/api/backup", nil)
	reqGetBk.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqGetBk)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/backup MUST return 405, got %d", rr.Code)
	}

	// 7. Deleting a nonexistent node ID MUST return 404
	_, cookie2, csrf2 := doLogin(t, h, "203.0.113.11:5555", "", "", "", "admin", "StrongPass!123")
	reqDelMiss := httptest.NewRequest(http.MethodPost, "/p-test/api/node/delete", bytes.NewBufferString(`{"id":"does-not-exist"}`))
	reqDelMiss.AddCookie(cookie2)
	reqDelMiss.Header.Set("X-CSRF-Token", csrf2)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqDelMiss)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting nonexistent node, got %d", rr.Code)
	}
}

func TestTrustProxyAntiSpoofCaddyXRealIPAndSecureCookie(t *testing.T) {
	_, h, _ := setupTestServer(t, true)
	// Attacker behind Caddy spoofs BOTH left XFF and random X-Real-IP; rightmost XFF is real IP (198.51.100.99)!
	for i := 0; i < 5; i++ {
		spoofXFF := "1.2.3." + string(rune('1'+i)) + ", 198.51.100.99"
		spoofXRI := "8.8.8." + string(rune('1'+i))
		rr, _, _ := doLogin(t, h, "127.0.0.1:4444", spoofXFF, spoofXRI, "https", "admin", "BadPass!")
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rr.Code)
		}
	}
	rrBlocked, _, _ := doLogin(t, h, "127.0.0.1:4445", "9.9.9.9, 198.51.100.99", "4.4.4.4", "https", "admin", "StrongPass!123")
	if rrBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("X-Real-IP / XFF spoofing bypassed rate limiter! expected 429, got %d", rrBlocked.Code)
	}
	rrAdmin, cookie, _ := doLogin(t, h, "127.0.0.1:4446", "203.0.113.50", "", "https", "admin", "StrongPass!123")
	if rrAdmin.Code != http.StatusOK || cookie == nil || !cookie.Secure || rrAdmin.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected 200 + Secure cookie + HSTS behind HTTPS proxy, got code=%d cookie=%+v", rrAdmin.Code, cookie)
	}
}

func TestBackupRestoreSignedPlaintextAndEncryptedPersianRoundTrip(t *testing.T) {
	srv, h, _ := setupTestServer(t, false)
	_, cookie, csrf := doLogin(t, h, "203.0.113.10:5555", "", "", "", "admin", "StrongPass!123")

	// 1. Signed plaintext backup (exact raw bytes embedded into restore wrapper — mirrors app.js!)
	reqPlain := httptest.NewRequest(http.MethodPost, "/p-test/api/backup", bytes.NewBufferString(`{"passphrase":""}`))
	reqPlain.AddCookie(cookie)
	reqPlain.Header.Set("X-CSRF-Token", csrf)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqPlain)
	if rr.Code != http.StatusOK {
		t.Fatalf("plaintext POST backup failed: %d (%s)", rr.Code, rr.Body.String())
	}
	rawSignedJSON := bytes.TrimSpace(rr.Body.Bytes())
	wrappedPlain := append([]byte(`{"passphrase":"","envelope":`), rawSignedJSON...)
	wrappedPlain = append(wrappedPlain, '}')
	reqRestorePlain := httptest.NewRequest(http.MethodPost, "/p-test/api/restore", bytes.NewReader(wrappedPlain))
	reqRestorePlain.AddCookie(cookie)
	reqRestorePlain.Header.Set("X-CSRF-Token", csrf)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqRestorePlain)
	if rr.Code != http.StatusOK {
		t.Fatalf("plaintext signed restore failed: %d (%s)", rr.Code, rr.Body.String())
	}

	// Re-login after restore invalidated sessions
	_, cookie, csrf = doLogin(t, h, "203.0.113.10:5555", "", "", "", "admin", "StrongPass!123")

	// 2. AES-256-GCM encrypted backup with UTF-8 Persian passphrase
	bkBody, _ := json.Marshal(map[string]string{"passphrase": "رمز-بکاپ-تست!"})
	reqBk := httptest.NewRequest(http.MethodPost, "/p-test/api/backup", bytes.NewReader(bkBody))
	reqBk.AddCookie(cookie)
	reqBk.Header.Set("X-CSRF-Token", csrf)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBk)
	if rr.Code != http.StatusOK {
		t.Fatalf("encrypted POST backup failed: %d (%s)", rr.Code, rr.Body.String())
	}
	envRaw := json.RawMessage(append([]byte(nil), rr.Body.Bytes()...))

	// Simulate restoring onto a new Iran server with its own Engine & IranIP
	_ = srv.store.Update(func(s *config.State) error {
		s.Tunnel.IranIP = "198.51.100.222"
		s.Tunnel.Engine = "amneziawg"
		s.Tunnel.TunDev = "awg0"
		return nil
	})

	// 3. Wrong passphrase fails 400
	badRestore, _ := json.Marshal(map[string]interface{}{"passphrase": "wrong-pass", "envelope": envRaw})
	reqBad := httptest.NewRequest(http.MethodPost, "/p-test/api/restore", bytes.NewReader(badRestore))
	reqBad.AddCookie(cookie)
	reqBad.Header.Set("X-CSRF-Token", csrf)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong passphrase, got %d", rr.Code)
	}

	// 4. Correct Persian passphrase + preserve_tunnel=1 preserves BOTH IranIP AND Engine ("amneziawg")
	okRestore, _ := json.Marshal(map[string]interface{}{"passphrase": "رمز-بکاپ-تست!", "envelope": envRaw})
	reqOK := httptest.NewRequest(http.MethodPost, "/p-test/api/restore?preserve_tunnel=1", bytes.NewReader(okRestore))
	reqOK.AddCookie(cookie)
	reqOK.Header.Set("X-CSRF-Token", csrf)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqOK)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on encrypted restore, got %d (%s)", rr.Code, rr.Body.String())
	}
	snap := srv.store.Snapshot()
	if snap.Tunnel.IranIP != "198.51.100.222" || snap.Tunnel.Engine != "amneziawg" {
		t.Fatalf("preserve_tunnel=1 did not preserve full tunnel: got ip=%q engine=%q", snap.Tunnel.IranIP, snap.Tunnel.Engine)
	}
}

func TestRestoreRequiresChecksumAndRejectsMaliciousPayloads(t *testing.T) {
	_, h, _ := setupTestServer(t, false)
	_, cookie, csrf := doLogin(t, h, "203.0.113.10:5555", "", "", "", "admin", "StrongPass!123")
	k1 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	k2Bytes := make([]byte, 32)
	k2Bytes[0] = 1
	k2 := base64.StdEncoding.EncodeToString(k2Bytes)

	signEnv := func(p BackupPayload, omitChecksum bool) []byte {
		rawP, _ := json.Marshal(p)
		sum := sha256.Sum256(rawP)
		cs := hex.EncodeToString(sum[:])
		if omitChecksum {
			cs = ""
		}
		b, _ := json.Marshal(BackupEnvelope{Version: "3.6", Payload: rawP, Checksum: cs})
		return b
	}

	cases := []struct {
		name string
		body []byte
	}{
		{
			name: "MissingChecksumRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
				},
			}, true),
		},
		{
			name: "UnsignedV3FlatStateBypassRejected",
			body: func() []byte {
				st := config.State{AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123")}
				b, _ := json.Marshal(BackupEnvelope{Version: "3.6", State: &st})
				return b
			}(),
		},
		{
			name: "InvalidPasswordHashRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: "a$b",
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
				},
			}, false),
		},
		{
			name: "DuplicatePeerIPRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
					Peers: []config.Peer{
						{ID: "1", Name: "p1", IP: "10.100.0.2", PublicKey: k1},
						{ID: "2", Name: "p2", IP: "10.100.0.2", PublicKey: k2},
					},
				},
			}, false),
		},
		{
			name: "PeerIPOutsideSubnetRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
					Peers:  []config.Peer{{ID: "1", Name: "p1", IP: "192.168.1.5", PublicKey: k1}},
				},
			}, false),
		},
		{
			name: "SplitLockWithEmptySubnetsRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					SplitLock:   true,
					GameSubnets: []string{},
					Tunnel:      config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
				},
			}, false),
		},
		{
			name: "BroadcastPeerIPRejected",
			body: signEnv(BackupPayload{
				Version: "3.6",
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
					Peers:  []config.Peer{{ID: "1", Name: "p1", IP: "10.100.0.255", PublicKey: k1}},
				},
			}, false),
		},
		{
			name: "MismatchedWGServerKeypairRejected",
			body: signEnv(BackupPayload{
				Version:   "3.6",
				WGPrivKey: k1,
				WGPubKey:  k2,
				State: config.State{
					AdminUser: "admin", PasswordHash: config.HashPassword("NewPass!123"),
					Tunnel: config.TunnelConfig{WGDev: "wg0", WGSubnet: "10.100.0.0/22", WGServerIP: "10.100.0.1"},
				},
			}, false),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/p-test/api/restore", bytes.NewReader(tc.body))
			req.AddCookie(cookie)
			req.Header.Set("X-CSRF-Token", csrf)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("%s: expected 400, got %d (%s)", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestWatchdogPauseAndDeployNoABBADeadlock(t *testing.T) {
	srv, _, _ := setupTestServer(t, false)
	wd := srv.watchdog

	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				wd.Pause()
				srv.deployMu.Lock()
				time.Sleep(time.Millisecond)
				srv.deployMu.Unlock()
				wd.Resume()
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				wd.checkMu.Lock()
				if wd.deployMu.TryLock() {
					time.Sleep(time.Millisecond)
					wd.deployMu.Unlock()
				}
				wd.checkMu.Unlock()
			}
		}()
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("AB-BA deadlock detected between deployMu and Watchdog checkMu!")
	}
}
