package netops

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ww-game-panel/internal/config"
)

// GenerateWGKeypair generates Curve25519 WireGuard keypairs natively in pure Go (zero OS forks, <0.1ms).
func GenerateWGKeypair() (priv string, pub string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("x25519 keygen failed: %w", err)
	}
	priv = base64.StdEncoding.EncodeToString(key.Bytes())
	pub = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	return priv, pub, nil
}

// DeriveWGPubKey computes the Curve25519 public key from a base64 private key natively in pure Go.
func DeriveWGPubKey(privB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid WireGuard private key")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// GenerateWGPSK generates a 256-bit WireGuard PresharedKey natively in pure Go (zero OS forks).
func GenerateWGPSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func ReadWGConfIfExist(dev string) ([]byte, bool) {
	if !ValidateInterface(dev) {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join("/etc/wireguard", dev+".conf"))
	if err != nil {
		return nil, false
	}
	return b, true
}

func WriteWGConfRaw(dev string, data []byte) error {
	if !ValidateInterface(dev) {
		return fmt.Errorf("invalid WireGuard interface name: %q", dev)
	}
	if err := os.MkdirAll("/etc/wireguard", 0700); err != nil {
		return err
	}
	return config.WriteFileAtomicSync(filepath.Join("/etc/wireguard", dev+".conf"), data, 0600)
}

func RemoveWGConf(dev string) {
	if ValidateInterface(dev) {
		_ = os.Remove(filepath.Join("/etc/wireguard", dev+".conf"))
	}
}

func RemoveWGServerKeys(dev string) {
	if ValidateInterface(dev) {
		_ = os.Remove(filepath.Join("/etc/wireguard", dev+"_server.key"))
		_ = os.Remove(filepath.Join("/etc/wireguard", dev+"_server.pub"))
	}
}

func ReadWGServerKeysIfExist(dev string) (priv string, pub string, ok bool) {
	if !ValidateInterface(dev) {
		return "", "", false
	}
	bPriv, e1 := os.ReadFile(filepath.Join("/etc/wireguard", dev+"_server.key"))
	bPub, e2 := os.ReadFile(filepath.Join("/etc/wireguard", dev+"_server.pub"))
	if e1 != nil || e2 != nil {
		return "", "", false
	}
	return strings.TrimSpace(string(bPriv)), strings.TrimSpace(string(bPub)), true
}

func EnsureWGServerKeys(dev string) (priv string, pub string, err error) {
	if !ValidateInterface(dev) {
		return "", "", fmt.Errorf("invalid WireGuard interface name")
	}
	if err := os.MkdirAll("/etc/wireguard", 0700); err != nil {
		return "", "", err
	}
	privPath := filepath.Join("/etc/wireguard", dev+"_server.key")
	pubPath := filepath.Join("/etc/wireguard", dev+"_server.pub")

	if bPriv, e1 := os.ReadFile(privPath); e1 == nil {
		p1 := strings.TrimSpace(string(bPriv))
		if derivedPub, dErr := DeriveWGPubKey(p1); dErr == nil {
			bPub, e2 := os.ReadFile(pubPath)
			p2 := strings.TrimSpace(string(bPub))
			if e2 != nil || p2 != derivedPub {
				// Auto-heal mismatched/missing .pub from valid .key
				_ = config.WriteFileAtomicSync(pubPath, []byte(derivedPub+"\n"), 0644)
			}
			return p1, derivedPub, nil
		}
	}

	priv, pub, err = GenerateWGKeypair()
	if err != nil {
		return "", "", err
	}
	if err := config.WriteFileAtomicSync(privPath, []byte(priv+"\n"), 0600); err != nil {
		return "", "", err
	}
	if err := config.WriteFileAtomicSync(pubPath, []byte(pub+"\n"), 0644); err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func WriteWGServerKeys(dev, priv, pub string) error {
	if !ValidateInterface(dev) {
		return fmt.Errorf("invalid WireGuard interface name: %q", dev)
	}
	priv = strings.TrimSpace(priv)
	pub = strings.TrimSpace(pub)
	if !ValidateWGKey(priv) || !ValidateWGKey(pub) {
		return fmt.Errorf("invalid WireGuard server key format")
	}
	derived, err := DeriveWGPubKey(priv)
	if err != nil || derived != pub {
		return fmt.Errorf("WireGuard server public key does not match private key")
	}
	if err := os.MkdirAll("/etc/wireguard", 0700); err != nil {
		return err
	}
	// Stage BOTH .key and .pub temp files before renaming either so partial disk failure never leaves mismatched keys
	privPath := filepath.Join("/etc/wireguard", dev+"_server.key")
	pubPath := filepath.Join("/etc/wireguard", dev+"_server.pub")
	stage := func(data []byte, perm os.FileMode) (string, error) {
		f, err := os.CreateTemp("/etc/wireguard", ".wwg-key-*")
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
	tmpPriv, err := stage([]byte(priv+"\n"), 0600)
	if err != nil {
		return err
	}
	tmpPub, err := stage([]byte(pub+"\n"), 0644)
	if err != nil {
		_ = os.Remove(tmpPriv)
		return err
	}
	if err := os.Rename(tmpPriv, privPath); err != nil {
		_ = os.Remove(tmpPriv)
		_ = os.Remove(tmpPub)
		return err
	}
	if err := os.Rename(tmpPub, pubPath); err != nil {
		_ = os.Remove(tmpPub)
		return err
	}
	if df, dErr := os.Open("/etc/wireguard"); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func subnetPrefixLen(cidr string) int {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 22
	}
	ones, _ := ipNet.Mask.Size()
	return ones
}

func RenderWGServerConfig(tun config.TunnelConfig, srvPriv, dataDir string, peers []config.Peer) string {
	var b strings.Builder
	prefix := subnetPrefixLen(tun.WGSubnet)
	postUp := fmt.Sprintf("%s --apply-routing --data-dir %s || true", ResolvePanelBinPath(), dataDir)

	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("Address = %s/%d\n", tun.WGServerIP, prefix))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", tun.WGPort))
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", srvPriv))
	b.WriteString(fmt.Sprintf("MTU = %d\n", tun.WGMTU))
	b.WriteString("Table = off\n")
	b.WriteString(fmt.Sprintf("PostUp = %s\n", postUp))

	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		b.WriteString(fmt.Sprintf("\n# %s (%s)\n", p.Name, p.ID))
		b.WriteString("[Peer]\n")
		b.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		if ValidateWGKey(p.PresharedKey) {
			b.WriteString(fmt.Sprintf("PresharedKey = %s\n", p.PresharedKey))
		}
		b.WriteString(fmt.Sprintf("AllowedIPs = %s/32\n", p.IP))
	}
	return b.String()
}

// RenderWGStrippedConfig renders a pure wg(8)-compatible config directly in Go (zero wg-quick strip bash forks!).
func RenderWGStrippedConfig(tun config.TunnelConfig, srvPriv string, peers []config.Peer) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", tun.WGPort))
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", srvPriv))
	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		b.WriteString("\n[Peer]\n")
		b.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		if ValidateWGKey(p.PresharedKey) {
			b.WriteString(fmt.Sprintf("PresharedKey = %s\n", p.PresharedKey))
		}
		b.WriteString(fmt.Sprintf("AllowedIPs = %s/32\n", p.IP))
	}
	return b.String()
}

func currentWGListenPort(wgDev string) int {
	out, err := RunCmd(3*time.Second, "wg", "show", wgDev, "listen-port")
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(strings.TrimSpace(out))
	return p
}

func currentWGAddressCIDR(wgDev string) string {
	out, err := RunCmd(3*time.Second, "ip", "-4", "-o", "addr", "show", "dev", wgDev)
	if err != nil {
		return ""
	}
	fields := strings.Fields(out)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "inet" {
			return fields[i+1]
		}
	}
	return ""
}

func isInterfaceUp(dev string) bool {
	out, err := RunCmd(3*time.Second, "ip", "link", "show", "dev", dev)
	if err != nil {
		return false
	}
	start := strings.Index(out, "<")
	end := strings.Index(out, ">")
	if start < 0 || end <= start {
		return false
	}
	for _, flag := range strings.Split(out[start+1:end], ",") {
		if flag == "UP" {
			return true
		}
	}
	return false
}

// SyncIranWireGuard performs full wg0 sync + firewall + ipset synchronization (used on Deploy/Restart/Restore).
func SyncIranWireGuard(tun config.TunnelConfig, dataDir string, peers []config.Peer, splitLock bool, subnets []string) error {
	unlock := lockNetOpsDeploy()
	defer unlock()
	return syncIranWireGuardLocked(tun, dataDir, peers, splitLock, subnets, true)
}

// StopWGInterface cleanly stops wg-quick@<dev> without deleting server keys or wg0.conf.
func StopWGInterface(wgDev string) {
	if !ValidateInterface(wgDev) {
		return
	}
	unlock := lockNetOpsDeploy()
	defer unlock()
	_, _ = RunCmd(10*time.Second, "systemctl", "stop", "wg-quick@"+wgDev)
	invalidateWGDumpCache()
}

// tryWGQuickSyncLocked attempts the zero-disruption wg syncconf fast-path without invoking systemctl.
func tryWGQuickSyncLocked(tun config.TunnelConfig, srvPriv, dataDir string, peers []config.Peer) (bool, error) {
	confPath := filepath.Join("/etc/wireguard", tun.WGDev+".conf")
	content := RenderWGServerConfig(tun, srvPriv, dataDir, peers)
	if err := config.WriteFileAtomicSync(confPath, []byte(content), 0600); err != nil {
		return false, err
	}
	expectedAddr := fmt.Sprintf("%s/%d", tun.WGServerIP, subnetPrefixLen(tun.WGSubnet))
	if !isInterfaceUp(tun.WGDev) || currentWGListenPort(tun.WGDev) != tun.WGPort || currentWGAddressCIDR(tun.WGDev) != expectedAddr {
		return false, nil
	}
	runDir := "/run/ww-game-panel"
	if os.MkdirAll(runDir, 0700) != nil {
		return false, nil
	}
	tmpFile, tErr := os.CreateTemp(runDir, "wg-strip-*.conf")
	if tErr != nil {
		return false, nil
	}
	tmpName := tmpFile.Name()
	_ = tmpFile.Chmod(0600)
	_, wErr := tmpFile.WriteString(RenderWGStrippedConfig(tun, srvPriv, peers))
	_ = tmpFile.Close()
	defer os.Remove(tmpName)
	if wErr != nil {
		return false, nil
	}
	if _, sErr := RunCmd(5*time.Second, "wg", "syncconf", tun.WGDev, tmpName); sErr == nil {
		invalidateWGDumpCache()
		return true, nil
	}
	return false, nil
}

// SyncIranWireGuardPeersOnly fast-path for high-throughput peer mutations (~15ms).
// If wg0 is down and needs systemctl restart, releases net.lock FIRST and delegates to SyncIranWireGuard
// (holding deploy.lock) so PostUp --apply-routing NEVER self-deadlocks!
func SyncIranWireGuardPeersOnly(tun config.TunnelConfig, dataDir string, peers []config.Peer, splitLock bool, subnets []string) error {
	if !ValidateInterface(tun.WGDev) {
		return fmt.Errorf("invalid WireGuard interface")
	}
	unlock := lockNetOps()
	srvPriv, _, err := EnsureWGServerKeys(tun.WGDev)
	if err != nil {
		unlock()
		return err
	}
	synced, err := tryWGQuickSyncLocked(tun, srvPriv, dataDir, peers)
	unlock()
	if err != nil {
		return err
	}
	if synced {
		return nil
	}
	return SyncIranWireGuard(tun, dataDir, peers, splitLock, subnets)
}

func syncIranWireGuardLocked(tun config.TunnelConfig, dataDir string, peers []config.Peer, splitLock bool, subnets []string, applyFirewall bool) error {
	if !ValidateInterface(tun.WGDev) {
		return fmt.Errorf("invalid WireGuard interface")
	}
	srvPriv, _, err := EnsureWGServerKeys(tun.WGDev)
	if err != nil {
		return err
	}
	routeDev := tun.RouteDev
	if routeDev == "" {
		routeDev = tun.TunDev
	}
	synced, err := tryWGQuickSyncLocked(tun, srvPriv, dataDir, peers)
	if err != nil {
		return err
	}
	if synced {
		if applyFirewall {
			_, _ = RunCmd(5*time.Second, "systemctl", "enable", "wg-quick@"+tun.WGDev)
			_, _ = RunCmd(3*time.Second, "ip", "link", "set", "dev", tun.WGDev, "mtu", strconv.Itoa(tun.WGMTU))
			applyWGForwardingRulesLocked(tun.WGDev, routeDev, tun.WGPort, splitLock, subnets)
		}
		return nil
	}

	svc := "wg-quick@" + tun.WGDev
	_, _ = RunCmd(10*time.Second, "systemctl", "enable", svc)
	if out, err := RunCmd(15*time.Second, "systemctl", "restart", svc); err != nil {
		return fmt.Errorf("failed to start %s: %s (%w)", svc, out, err)
	}
	invalidateWGDumpCache()
	ZeroAllRPFilters()
	applyWGForwardingRulesLocked(tun.WGDev, routeDev, tun.WGPort, splitLock, subnets)
	return nil
}

func wgInputTCPShadowMatchers(wgDev string) []IptablesRuleMatch {
	return []IptablesRuleMatch{
		{Target: "ufw-before-input"},
		{Target: "ACCEPT", InIF: wgDev},
		{Target: "ACCEPT", Prot: "all", InIF: "*"},
		{Target: "ACCEPT", Prot: "tcp", InIF: "*"},
	}
}

// IsWGInputTCPDropOrdered checks that wgDev TCP NEW DROP sits strictly ABOVE UFW/ACCEPT rules
// without triggering false heals when unrelated rules (lo ACCEPT, fail2ban, ICMP echo-reply) sit above it!
func IsWGInputTCPDropOrdered(wgDev string) bool {
	return IsIptablesRuleOrdered("filter", "INPUT", IptablesRuleMatch{
		Target:   "DROP",
		Prot:     "tcp",
		InIF:     wgDev,
		Contains: []string{"ctstate", "NEW"},
	}, "", wgInputTCPShadowMatchers(wgDev))
}

// RewriteWGConfFromState atomically rewrites /etc/wireguard/<dev>.conf from a rolled-back state without touching kernel.
func RewriteWGConfFromState(tun config.TunnelConfig, dataDir string, peers []config.Peer) {
	if !ValidateInterface(tun.WGDev) {
		return
	}
	srvPriv, _, ok := ReadWGServerKeysIfExist(tun.WGDev)
	if !ok {
		return
	}
	confPath := filepath.Join("/etc/wireguard", tun.WGDev+".conf")
	_ = config.WriteFileAtomicSync(confPath, []byte(RenderWGServerConfig(tun, srvPriv, dataDir, peers)), 0600)
}

func ApplyWGForwardingRules(wgDev, routeDev string, wgPort int, splitLock bool, subnets []string) {
	unlock := lockNetOps()
	defer unlock()
	applyWGForwardingRulesLocked(wgDev, routeDev, wgPort, splitLock, subnets)
}

func applyWGForwardingRulesLocked(wgDev, routeDev string, wgPort int, splitLock bool, subnets []string) {
	if !ValidateInterface(wgDev) || !ValidateInterface(routeDev) {
		return
	}
	if ValidatePort(wgPort) {
		_ = EnsureIptablesTopRule("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(wgPort), "-j", "ACCEPT")
	}
	// Block players from initiating NEW TCP connections to host services (SSH / Web Panel) via wg0 gateway IP!
	if !IsWGInputTCPDropOrdered(wgDev) {
		_ = ForceIptablesTopRule("filter", "INPUT", "-i", wgDev, "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP")
	}

	// Bidirectional TCPMSS clamping
	_ = EnsureIptablesTopRule("mangle", "FORWARD", "-i", wgDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
	_ = EnsureIptablesTopRule("mangle", "FORWARD", "-o", wgDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")

	// Core forwarding (ACCEPT rules installed BEFORE security DROP rules are forced on top)
	_ = EnsureIptablesTopRule("filter", "FORWARD", "-i", routeDev, "-o", wgDev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	_ = EnsureIptablesTopRule("filter", "FORWARD", "-i", wgDev, "-o", routeDev, "-j", "ACCEPT")

	// Security DROP rules strictly ABOVE outbound FORWARD ACCEPT (column-aware; preserves counters!)
	outAccept := IptablesRuleMatch{Target: "ACCEPT", InIF: wgDev, OutIF: routeDev}
	if !IsIptablesRuleAboveAccept("filter", "FORWARD", IptablesRuleMatch{Target: "DROP", InIF: wgDev, Dest: "169.254.169.254"}, outAccept) {
		_ = ForceIptablesTopRule("filter", "FORWARD", "-i", wgDev, "-d", "169.254.169.254/32", "-j", "DROP")
	}
	if !IsIptablesRuleAboveAccept("filter", "FORWARD", IptablesRuleMatch{Target: "DROP", InIF: wgDev, OutIF: wgDev}, outAccept) {
		_ = ForceIptablesTopRule("filter", "FORWARD", "-i", wgDev, "-o", wgDev, "-j", "DROP")
	}

	if _, err := RunCmd(4*time.Second, "ip6tables", "-w", "5", "-C", "FORWARD", "-i", wgDev, "-j", "DROP"); err != nil {
		_, _ = RunCmd(4*time.Second, "ip6tables", "-w", "5", "-I", "FORWARD", "1", "-i", wgDev, "-j", "DROP")
	}
	ApplyQdisc(wgDev, "wg")
	_ = applySplitLockLocked(wgDev, routeDev, splitLock, subnets)
}

// RenderClientConfig dynamically resolves "@game" to the current GameSubnets and omits DNS/::/0 on split tunnels.
func RenderClientConfig(tun config.TunnelConfig, srvPub string, p config.Peer, gameSubnets []string) (string, error) {
	if !ValidateIPv4(tun.IranIP) {
		return "", fmt.Errorf("Iran public IP is not configured yet; deploy the tunnel first")
	}
	rawAllowed := strings.TrimSpace(p.AllowedIPs)
	if rawAllowed == "@game" {
		if len(gameSubnets) > 0 {
			rawAllowed = strings.Join(gameSubnets, ", ")
		} else {
			rawAllowed = "0.0.0.0/0"
		}
	}
	allowed, err := ValidateAllowedIPsList(rawAllowed)
	if err != nil {
		allowed = "0.0.0.0/0"
	}
	isFullTunnel := allowed == "0.0.0.0/0"
	if p.BlockIPv6 && isFullTunnel {
		allowed = "0.0.0.0/0, ::/0"
	}
	dnsLine := ""
	if isFullTunnel {
		dnsLine = "DNS = 1.1.1.1\n"
	}
	pskLine := ""
	if ValidateWGKey(p.PresharedKey) {
		pskLine = fmt.Sprintf("PresharedKey = %s\n", p.PresharedKey)
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
%sMTU = %d

[Peer]
PublicKey = %s
%sEndpoint = %s:%d
AllowedIPs = %s
PersistentKeepalive = 20
`, p.PrivateKey, p.IP, dnsLine, tun.WGMTU, srvPub, pskLine, tun.IranIP, tun.WGPort, allowed), nil
}

func GenerateQRSVG(text string) (string, error) {
	if len(text) > 2900 {
		return "", fmt.Errorf("کانفیگ به دلیل تعداد زیاد رنج‌های Split Tunneling بزرگ‌تر از سقف QR Code است؛ از دکمه کپی یا دانلود .conf استفاده کنید")
	}
	svg, err := RunCmdWithStdin(5*time.Second, text, "qrencode", "-t", "SVG", "-m", "2")
	if err != nil {
		return "", fmt.Errorf("qrencode failed: %w", err)
	}
	if !strings.Contains(svg, `xmlns="http://www.w3.org/2000/svg"`) {
		svg = strings.Replace(svg, "<svg ", `<svg xmlns="http://www.w3.org/2000/svg" `, 1)
	}
	return svg, nil
}

type WGPeerDump struct {
	PublicKey       string
	LatestHandshake int64
	RXBytes         uint64
	TXBytes         uint64
}

var (
	wgDumpMu    sync.Mutex
	wgDumpDev   string
	wgDumpAt    time.Time
	wgDumpCache map[string]WGPeerDump
)

func invalidateWGDumpCache() {
	wgDumpMu.Lock()
	wgDumpAt = time.Time{}
	wgDumpMu.Unlock()
}

// ReadWGDumpCached serves high-frequency sales-bot/dashboard reads from a 2s cache without spawning wg(8) storms.
func ReadWGDumpCached(wgDev string) map[string]WGPeerDump {
	wgDumpMu.Lock()
	if wgDumpDev == wgDev && time.Since(wgDumpAt) < 2*time.Second && wgDumpCache != nil {
		cp := make(map[string]WGPeerDump, len(wgDumpCache))
		for k, v := range wgDumpCache {
			cp[k] = v
		}
		wgDumpMu.Unlock()
		return cp
	}
	wgDumpMu.Unlock()

	fresh := ReadWGDump(wgDev)
	wgDumpMu.Lock()
	wgDumpDev = wgDev
	wgDumpAt = time.Now()
	wgDumpCache = make(map[string]WGPeerDump, len(fresh))
	for k, v := range fresh {
		wgDumpCache[k] = v
	}
	wgDumpMu.Unlock()
	return fresh
}

func ReadWGDump(wgDev string) map[string]WGPeerDump {
	res := make(map[string]WGPeerDump)
	if !ValidateInterface(wgDev) {
		return res
	}
	out, err := RunCmd(4*time.Second, "wg", "show", wgDev, "dump")
	if err != nil {
		return res
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 7 {
			continue
		}
		hs, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseUint(fields[5], 10, 64)
		tx, _ := strconv.ParseUint(fields[6], 10, 64)
		res[fields[0]] = WGPeerDump{
			PublicKey:       fields[0],
			LatestHandshake: hs,
			RXBytes:         rx,
			TXBytes:         tx,
		}
	}
	return res
}

func AllocateNextPeerIP(wgSubnet, serverIP string, peers []config.Peer) (string, error) {
	_, ipNet, err := net.ParseCIDR(wgSubnet)
	if err != nil {
		return "", fmt.Errorf("invalid WireGuard subnet %q: %w", wgSubnet, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return "", fmt.Errorf("only IPv4 subnets are supported")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return "", fmt.Errorf("unsupported subnet prefix /%d", ones)
	}

	used := make(map[string]bool, len(peers)+1)
	used[serverIP] = true
	for _, p := range peers {
		used[p.IP] = true
	}

	netUint := binary.BigEndian.Uint32(ip4)
	totalHosts := uint32(1) << uint32(32-ones)
	for offset := uint32(2); offset < totalHosts-1; offset++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], netUint+offset)
		if b[3] == 0 || b[3] == 255 {
			continue
		}
		cand := net.IPv4(b[0], b[1], b[2], b[3]).String()
		if !used[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("no free IP addresses left in %s", wgSubnet)
}
