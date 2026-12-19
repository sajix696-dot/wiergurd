package netops

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ww-game-panel/internal/config"
)

func TestStrictIPv4SanitizeSecretsAndNativeX25519Keygen(t *testing.T) {
	if !ValidateIPv4("198.51.100.1") {
		t.Fatal("expected canonical IPv4 to pass")
	}
	for _, bad := range []string{" 198.51.100.1", "198.51.100.1 ", "::ffff:198.51.100.1", "01.02.03.04", "not-an-ip"} {
		if ValidateIPv4(bad) {
			t.Fatalf("ValidateIPv4 MUST reject non-canonical IP %q", bad)
		}
	}

	rawErr := `Post "https://api.telegram.org/bot12345678:AABBCCDD_secret1234567890/sendMessage": timeout`
	redacted := SanitizeSecrets(rawErr)
	if strings.Contains(redacted, "secret1234567890") || !strings.Contains(redacted, "REDACTED") {
		t.Fatalf("SanitizeSecrets failed to redact bot token: %s", redacted)
	}

	priv, pub, err := GenerateWGKeypair()
	if err != nil || !ValidateWGKey(priv) || !ValidateWGKey(pub) {
		t.Fatalf("GenerateWGKeypair failed: err=%v", err)
	}
	derived, err := DeriveWGPubKey(priv)
	if err != nil || derived != pub {
		t.Fatalf("DeriveWGPubKey mismatch: got %q want %q err=%v", derived, pub, err)
	}
	psk, err := GenerateWGPSK()
	if err != nil || !ValidateWGKey(psk) {
		t.Fatalf("GenerateWGPSK failed: err=%v", err)
	}
}

func TestRealFlockAcquireHookLockAndApplySavedRoutingNoDeadlock(t *testing.T) {
	// Point lock files to t.TempDir() so real syscall.Flock is exercised even on non-root CI runners!
	origDeploy, origNet := deployLockPath, netLockPath
	dir := t.TempDir()
	deployLockPath = filepath.Join(dir, "deploy.lock")
	netLockPath = filepath.Join(dir, "net.lock")
	defer func() {
		deployLockPath = origDeploy
		netLockPath = origNet
	}()

	skip, unlock := AcquireHookLock()
	if skip {
		t.Fatal("AcquireHookLock unexpectedly skipped when no deploy is active")
	}
	unlock()

	// Verify IsDeployLockHeld accurately reflects exclusive deploy lock
	if IsDeployLockHeld() {
		t.Fatal("IsDeployLockHeld should be false when idle")
	}

	// Concurrent hooks must serialize cleanly without deadlocking or skipping each other
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sk, ul := AcquireHookLock()
			if sk {
				t.Error("boot hook unexpectedly skipped when no deploy holds LOCK_EX")
			}
			ul()
		}()
	}
	wg.Wait()

	st := config.DefaultState("master")
	st.Tunnel.Deployed = false
	if err := ApplySavedRoutingHook(st); err != nil {
		t.Fatalf("ApplySavedRoutingHook failed: %v", err)
	}
}

func TestRenderWGServerConfigIncludesTableOff(t *testing.T) {
	tun := config.TunnelConfig{WGServerIP: "10.100.0.1", WGSubnet: "10.100.0.0/22", WGPort: 51820, WGMTU: 1280}
	priv, pub, _ := GenerateWGKeypair()
	cfg := RenderWGServerConfig(tun, priv, "/etc/ww-game-panel", []config.Peer{
		{ID: "p1", Name: "player1", IP: "10.100.0.2", PublicKey: pub, Enabled: true},
	})
	if !strings.Contains(cfg, "Table = off") {
		t.Fatalf("wg0.conf MUST include 'Table = off' for 1,000-peer scale:\n%s", cfg)
	}
}

func TestSSRFBlocksMapped6to4AndLoopback(t *testing.T) {
	for _, ipStr := range []string{"127.0.0.1", "0.0.0.1", "100.64.0.1", "169.254.169.254", "2002:7f00:0001::1", "64:ff9b::7f00:1"} {
		if !IsDisallowedSSRFIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected SSRF block for %s", ipStr)
		}
	}
	for _, u := range []string{"https://api.telegram.org/bot/../admin", "https://api.telegram.org:8443", "https://0.0.0.1"} {
		if _, err := ValidateTelegramBaseURL(u); err == nil {
			t.Fatalf("expected URL rejection for %q", u)
		}
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	if _, err := SafeHTTPClient().Get(ts.URL); err == nil {
		t.Fatal("SafeHTTPClient MUST refuse dialing loopback server")
	}
}

func TestRenderClientConfigDynamicGameMarkerSplitAndPSK(t *testing.T) {
	tun := config.TunnelConfig{IranIP: "198.51.100.1", WGPort: 51820, WGMTU: 1280}
	priv, pub, _ := GenerateWGKeypair()
	psk, _ := GenerateWGPSK()
	gameSubnets := []string{"1.1.1.1/32", "15.184.0.0/15"}

	pSplit := config.Peer{IP: "10.100.0.2", PrivateKey: priv, PresharedKey: psk, AllowedIPs: "@game", BlockIPv6: true}
	cfg1, err := RenderClientConfig(tun, pub, pSplit, gameSubnets)
	if err != nil {
		t.Fatalf("RenderClientConfig split failed: %v", err)
	}
	if !strings.Contains(cfg1, "AllowedIPs = 1.1.1.1/32, 15.184.0.0/15") || strings.Contains(cfg1, "::/0") || strings.Contains(cfg1, "DNS = 1.1.1.1") {
		t.Fatalf("unexpected split config:\n%s", cfg1)
	}
	if !strings.Contains(cfg1, "PresharedKey = "+psk) {
		t.Fatalf("expected PresharedKey in client config:\n%s", cfg1)
	}

	pFull := config.Peer{IP: "10.100.0.3", PrivateKey: priv, AllowedIPs: "0.0.0.0/0", BlockIPv6: true}
	cfg2, err := RenderClientConfig(tun, pub, pFull, gameSubnets)
	if err != nil {
		t.Fatalf("RenderClientConfig full failed: %v", err)
	}
	if !strings.Contains(cfg2, "AllowedIPs = 0.0.0.0/0, ::/0") || !strings.Contains(cfg2, "DNS = 1.1.1.1") {
		t.Fatalf("full tunnel missing ::/0 or DNS:\n%s", cfg2)
	}
}

func TestAllocateNextPeerIPAndWaterWallNATJSON(t *testing.T) {
	peers := make([]config.Peer, 0, 265)
	for i := 0; i < 265; i++ {
		ip, err := AllocateNextPeerIP("10.100.0.0/22", "10.100.0.1", peers)
		if err != nil {
			t.Fatalf("failed at peer %d: %v", i, err)
		}
		if strings.HasSuffix(ip, ".0") || strings.HasSuffix(ip, ".255") {
			t.Fatalf("allocated boundary IP %s", ip)
		}
		peers = append(peers, config.Peer{IP: ip})
	}
	tun := config.TunnelConfig{IranIP: "198.51.100.1", TunDev: "ww0", TunIrIP: "10.200.0.2", TunTrIP: "10.200.0.1", TunMTU: 1380}
	js, err := RenderWaterWallPingJSON("iran", tun, "10.0.0.5", "203.0.113.2")
	if err != nil {
		t.Fatalf("RenderWaterWallPingJSON error: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	// Verify WaterWall v1.6.1 TunDevice critical keys
	for _, want := range []string{`"device-mtu": 1380`, `"route-table": "off"`, `"fragment-policy": "reassemble"`, `"opaque-flow-mode": "peer"`, `"PingClient"`, `"RawSocket"`} {
		if !strings.Contains(js, want) {
			t.Fatalf("WaterWall JSON missing required v1.6.1 key %s:\n%s", want, js)
		}
	}
}

func TestParseIptablesVerboseColumnAwareLegacyAndNFT(t *testing.T) {
	// 9-column iptables-legacy / iptables-nft <= 1.8.8 output with %-6s padding (`wg0    wg0`)
	legacyOut := `Chain FORWARD (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 DROP       all  --  wg0    wgtun0  0.0.0.0/0            0.0.0.0/0            ! match-set ww_game_ips dst /* ww-game-panel */
    0     0 DROP       all  --  wg0    wg0     0.0.0.0/0            0.0.0.0/0            /* ww-game-panel */
    0     0 DROP       all  --  wg0    *       0.0.0.0/0            169.254.169.254      /* ww-game-panel */
   10   800 ACCEPT     all  --  wgtun0 wg0     0.0.0.0/0            0.0.0.0/0            ctstate RELATED,ESTABLISHED /* ww-game-panel */
   20  1600 ACCEPT     all  --  wg0    wgtun0  0.0.0.0/0            0.0.0.0/0            /* ww-game-panel */`

	outAccept := IptablesRuleMatch{Target: "ACCEPT", InIF: "wg0", OutIF: "wgtun0"}
	if !ParseIptablesVerboseRuleAboveAccept(legacyOut, IptablesRuleMatch{Target: "DROP", InIF: "wg0", OutIF: "wg0"}, outAccept) {
		t.Fatal("failed to detect padded wg0->wg0 DROP above wg0->wgtun0 ACCEPT in 9-column output")
	}
	if !ParseIptablesVerboseRuleAboveAccept(legacyOut, IptablesRuleMatch{Target: "DROP", InIF: "wg0", Dest: "169.254.169.254"}, outAccept) {
		t.Fatal("failed to detect metadata DROP above ACCEPT in 9-column output")
	}
	if !ParseIptablesVerboseRuleAboveAccept(legacyOut, IptablesRuleMatch{Target: "DROP", InIF: "wg0", OutIF: "wgtun0", Contains: []string{IPSetName}}, outAccept) {
		t.Fatal("failed to detect ipset DROP above ACCEPT in 9-column output")
	}

	// 8-column iptables-nft 1.8.9+ output (no `opt` column) + return ACCEPT ABOVE DROP must STILL pass because outbound ACCEPT is BELOW DROP!
	nftOut := `Chain FORWARD (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot in     out     source               destination
    5   400 ACCEPT     all  wgtun0 wg0     0.0.0.0/0            0.0.0.0/0            ctstate RELATED,ESTABLISHED
    0     0 DROP       all  wg0    wg0     0.0.0.0/0            0.0.0.0/0
   20  1600 ACCEPT     all  wg0    wgtun0  0.0.0.0/0            0.0.0.0/0`

	if !ParseIptablesVerboseRuleAboveAccept(nftOut, IptablesRuleMatch{Target: "DROP", InIF: "wg0", OutIF: "wg0"}, outAccept) {
		t.Fatal("8-column parser must distinguish return ACCEPT (wgtun0->wg0) from outbound ACCEPT (wg0->wgtun0)")
	}

	// If outbound ACCEPT sits ABOVE DROP, MUST return false!
	badOrder := `Chain FORWARD (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
   20  1600 ACCEPT     all  --  wg0    wgtun0  0.0.0.0/0            0.0.0.0/0
    0     0 DROP       all  --  wg0    wg0     0.0.0.0/0            0.0.0.0/0`
	if ParseIptablesVerboseRuleAboveAccept(badOrder, IptablesRuleMatch{Target: "DROP", InIF: "wg0", OutIF: "wg0"}, outAccept) {
		t.Fatal("MUST return false when outbound ACCEPT precedes DROP")
	}

	// Verify ParseIptablesVerboseTopMatch on INPUT chain enforces Prot: "tcp" and rejects non-TCP or prefix-matched IPs!
	inputTop := `Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 DROP       tcp  --  wg0    *       0.0.0.0/0            0.0.0.0/0            ctstate NEW /* ww-game-panel */`
	if !ParseIptablesVerboseTopMatch(inputTop, IptablesRuleMatch{Target: "DROP", Prot: "tcp", InIF: "wg0", Contains: []string{"ctstate", "NEW"}}) {
		t.Fatal("expected ParseIptablesVerboseTopMatch to match TCP NEW DROP on INPUT line 1")
	}
	udpTop := `Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 DROP       udp  --  wg0    *       0.0.0.0/0            0.0.0.0/0            ctstate NEW`
	if ParseIptablesVerboseTopMatch(udpTop, IptablesRuleMatch{Target: "DROP", Prot: "tcp", InIF: "wg0", Contains: []string{"ctstate", "NEW"}}) {
		t.Fatal("Prot: tcp MUST NOT match a UDP DROP rule")
	}

	// Verify exact Src match on ICMP DROP (198.51.100.1 MUST NOT match 198.51.100.10!)
	icmpTop := `Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot in     out     source               destination
    0     0 DROP       icmp *      *       198.51.100.10        0.0.0.0/0            icmptype 8`
	if ParseIptablesVerboseTopMatch(icmpTop, IptablesRuleMatch{Target: "DROP", Prot: "icmp", Src: "198.51.100.1", Contains: []string{"icmptype 8"}}) {
		t.Fatal("exact Src match MUST NOT prefix-match 198.51.100.1 against 198.51.100.10")
	}
	if !ParseIptablesVerboseTopMatch(icmpTop, IptablesRuleMatch{Target: "DROP", Prot: "icmp", Src: "198.51.100.10", Contains: []string{"icmptype 8"}}) {
		t.Fatal("exact Src match should match 198.51.100.10")
	}

	// Verify NFQUEUE-safe ICMP DROP ordering on Turkey (must sit BELOW NFQUEUE and ABOVE ufw-before-input!)
	nfqGood := `Chain INPUT (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot in     out     source               destination
   50  4000 NFQUEUE    all  *      *       198.51.100.1         0.0.0.0/0            NFQUEUE num 0
    0     0 DROP       icmp *      *       198.51.100.1         0.0.0.0/0            icmptype 8
    0     0 ACCEPT     icmp *      *       198.51.100.1         0.0.0.0/0            icmptype 0
  100  8000 ufw-before-input all * *       0.0.0.0/0            0.0.0.0/0`
	icmpDropRule := IptablesRuleMatch{Target: "DROP", Prot: "icmp", Src: "198.51.100.1", Contains: []string{"icmptype 8"}}
	if ok, _ := ParseIptablesVerboseRuleOrdered(nfqGood, icmpDropRule, "NFQUEUE", icmpShadowMatchers()); !ok {
		t.Fatal("ICMP DROP below NFQUEUE and above ufw-before-input MUST pass")
	}
	nfqBad := `Chain INPUT (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot in     out     source               destination
    0     0 DROP       icmp *      *       198.51.100.1         0.0.0.0/0            icmptype 8
   50  4000 NFQUEUE    all  *      *       198.51.100.1         0.0.0.0/0            NFQUEUE num 0`
	if ok, pos := ParseIptablesVerboseRuleOrdered(nfqBad, icmpDropRule, "NFQUEUE", icmpShadowMatchers()); ok || pos != 3 {
		t.Fatalf("ICMP DROP ABOVE NFQUEUE MUST fail and recommend insertPos=3, got ok=%v pos=%d", ok, pos)
	}

	// Verify Iran INPUT TCP NEW DROP ignores unrelated lo ACCEPT / fail2ban / echo-reply above it (zero heal loop!)
	iranInput := `Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 f2b-sshd   tcp  --  *      *       0.0.0.0/0            0.0.0.0/0
   10   600 ACCEPT     all  --  lo     *       0.0.0.0/0            0.0.0.0/0
    5   400 ACCEPT     icmp --  *      *       203.0.113.5          0.0.0.0/0            icmptype 0
    0     0 DROP       tcp  --  wg0    *       0.0.0.0/0            0.0.0.0/0            ctstate NEW
   99  9000 ufw-before-input all -- *  *       0.0.0.0/0            0.0.0.0/0`
	wgTCPDrop := IptablesRuleMatch{Target: "DROP", Prot: "tcp", InIF: "wg0", Contains: []string{"ctstate", "NEW"}}
	if ok, _ := ParseIptablesVerboseRuleOrdered(iranInput, wgTCPDrop, "", wgInputTCPShadowMatchers("wg0")); !ok {
		t.Fatal("wg0 TCP NEW DROP below lo/fail2ban/echo-reply and above ufw-before-input MUST pass")
	}
}

func TestHopByHopMTUInvariant(t *testing.T) {
	// wg0 is terminated on Iran; plain WGMTU IPv4 packet enters wgtun0 -> adds 60B WG -> enters ww0 -> adds 38B Ping+ICMP+IPv4
	st := config.DefaultState("master")
	if st.Tunnel.InnerWG.MTU < st.Tunnel.WGMTU {
		t.Fatalf("InnerWG.MTU (%d) < WGMTU (%d)", st.Tunnel.InnerWG.MTU, st.Tunnel.WGMTU)
	}
	if st.Tunnel.InnerWG.MTU+60 > st.Tunnel.TunMTU {
		t.Fatalf("InnerWG encapsulated packet (%d) exceeds TunMTU (%d)", st.Tunnel.InnerWG.MTU+60, st.Tunnel.TunMTU)
	}
	if st.Tunnel.TunMTU+38 > 1500 {
		t.Fatalf("WaterWall outer packet (%d) exceeds 1500B Ethernet MTU", st.Tunnel.TunMTU+38)
	}
}
