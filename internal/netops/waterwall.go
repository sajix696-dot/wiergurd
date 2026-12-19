package netops

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ww-game-panel/internal/config"
)

func CheckWaterWallInstalled(wwDir string) error {
	wwBin := filepath.Join(wwDir, "Waterwall")
	info, err := os.Stat(wwBin)
	if err != nil {
		return fmt.Errorf("Waterwall binary missing at %s (re-run install.sh)", wwBin)
	}
	if info.Mode()&0111 == 0 {
		return fmt.Errorf("Waterwall binary at %s is not executable", wwBin)
	}
	return nil
}

// WriteWaterWallCore uses workers=1 for single-TUN gaming tunnels and 0700/0600 atomic writes.
func WriteWaterWallCore(wwDir string) error {
	if err := os.MkdirAll(filepath.Join(wwDir, "configs"), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(wwDir, "log"), 0700); err != nil {
		return err
	}
	coreJSON := `{
  "log": {
    "path": "log/",
    "core": { "loglevel": "INFO", "file": "core.log", "console": false },
    "network": { "loglevel": "WARN", "file": "network.log", "console": false },
    "dns": { "loglevel": "SILENT", "file": "dns.log", "console": false }
  },
  "misc": {
    "workers": 1,
    "ram-profile": "server",
    "tcp-tune": false,
    "try-enabling-bbr": false
  },
  "configs": [
    "configs/tunnel.json"
  ]
}
`
	return config.WriteFileAtomicSync(filepath.Join(wwDir, "core.json"), []byte(coreJSON), 0600)
}

func RenderWaterWallPingJSON(role string, tun config.TunnelConfig, localSrcIP, peerPub string) (string, error) {
	if !ValidateIPv4(localSrcIP) || !ValidateIPv4(peerPub) {
		return "", fmt.Errorf("invalid IPv4 address (localSrc=%q, peerPub=%q)", localSrcIP, peerPub)
	}
	if !ValidateInterface(tun.TunDev) {
		return "", fmt.Errorf("invalid tunnel device name")
	}

	var localTun, peerTun, pingName, pingType string
	var icmpType int
	if role == "turkey" {
		localTun = tun.TunTrIP
		peerTun = tun.TunIrIP
		pingName = "ping_server"
		pingType = "PingServer"
		icmpType = 0
	} else {
		localTun = tun.TunIrIP
		peerTun = tun.TunTrIP
		pingName = "ping_client"
		pingType = "PingClient"
		icmpType = 8
	}

	return fmt.Sprintf(`{
  "name": "%s-ping-raw",
  "nodes": [
    {
      "name": "tun",
      "type": "TunDevice",
      "settings": {
        "device-name": "%s",
        "device-ip": "%s/24",
        "device-mtu": %d,
        "route-table": "off",
        "fragment-policy": "reassemble",
        "opaque-flow-mode": "peer"
      },
      "next": "ip_out_src"
    },
    {
      "name": "ip_out_src",
      "type": "IpOverrider",
      "settings": {
        "direction": "up",
        "mode": "source-ip",
        "ipv4": "%s"
      },
      "next": "ip_out_dst"
    },
    {
      "name": "ip_out_dst",
      "type": "IpOverrider",
      "settings": {
        "direction": "up",
        "mode": "dest-ip",
        "ipv4": "%s"
      },
      "next": "ip_in_src"
    },
    {
      "name": "ip_in_src",
      "type": "IpOverrider",
      "settings": {
        "direction": "down",
        "mode": "source-ip",
        "ipv4": "%s"
      },
      "next": "ip_in_dst"
    },
    {
      "name": "ip_in_dst",
      "type": "IpOverrider",
      "settings": {
        "direction": "down",
        "mode": "dest-ip",
        "ipv4": "%s"
      },
      "next": "%s"
    },
    {
      "name": "%s",
      "type": "%s",
      "settings": {
        "icmp-type": %d,
        "icmp-code": 0
      },
      "next": "raw"
    },
    {
      "name": "raw",
      "type": "RawSocket",
      "settings": {
        "capture-filter-mode": "source-ip",
        "capture-ip": "%s",
        "opaque-flow-mode": "peer"
      }
    }
  ]
}
`, role, tun.TunDev, localTun, tun.TunMTU, localSrcIP, peerPub, peerTun, localTun, pingName, pingName, pingType, icmpType, peerPub), nil
}

func GenerateInnerWGParams(port, outerMTU int) (config.InnerWGParams, error) {
	if !ValidatePort(port) {
		port = 51821
	}
	irPriv, irPub, err := GenerateWGKeypair()
	if err != nil {
		return config.InnerWGParams{}, fmt.Errorf("inner wg iran keypair failed: %w", err)
	}
	trPriv, trPub, err := GenerateWGKeypair()
	if err != nil {
		return config.InnerWGParams{}, fmt.Errorf("inner wg turkey keypair failed: %w", err)
	}
	psk, _ := GenerateWGPSK()
	innerMTU := outerMTU - 80
	if innerMTU < 1200 {
		innerMTU = 1200
	}
	return config.InnerWGParams{
		Dev:        "wgtun0",
		Port:       port,
		TunTrIP:    "10.201.0.1",
		TunIrIP:    "10.201.0.2",
		MTU:        innerMTU,
		PSK:        psk,
		IranPriv:   irPriv,
		IranPub:    irPub,
		TurkeyPriv: trPriv,
		TurkeyPub:  trPub,
	}, nil
}

// applyRawNoTrack uses modern "-j CT --notrack" (works on Ubuntu 22/24 & Debian 12 iptables-nft).
func applyRawNoTrack(peerPub string) {
	if !ValidateIPv4(peerPub) {
		return
	}
	_ = EnsureIptablesTopRule("raw", "PREROUTING", "-s", peerPub, "-p", "icmp", "-j", "CT", "--notrack")
	_ = EnsureIptablesTopRule("raw", "OUTPUT", "-d", peerPub, "-p", "icmp", "-j", "CT", "--notrack")
}

func icmpShadowMatchers() []IptablesRuleMatch {
	return []IptablesRuleMatch{
		{Target: "ufw-before-input"},
		{Target: "ACCEPT", Prot: "all", NotInIF: "lo"},
		{Target: "ACCEPT", Prot: "icmp", NotInIF: "lo", NotContains: []string{"icmptype 0"}},
	}
}

// ApplyICMPDropRule suppresses Linux kernel echo-reply on Turkey (PingServer) ONLY,
// inserting strictly BELOW WaterWall's NFQUEUE rules and strictly ABOVE UFW/ACCEPT rules!
func ApplyICMPDropRule(peerPub string) {
	if ValidateIPv4(peerPub) {
		applyRawNoTrack(peerPub)
		_ = EnsureIptablesRuleBelowTarget("filter", "INPUT", "NFQUEUE", "-s", peerPub, "-p", "icmp", "--icmp-type", "echo-reply", "-j", "ACCEPT")
		_ = ForceIptablesRuleBelowTarget("filter", "INPUT", "NFQUEUE", "-s", peerPub, "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP")
	}
}

// IsICMPDropAtTop verifies echo-request DROP for exact peerPub sits strictly BELOW NFQUEUE
// and strictly ABOVE UFW's ufw-before-input / generic ACCEPT rules.
func IsICMPDropAtTop(peerPub string) bool {
	if !ValidateIPv4(peerPub) {
		return true
	}
	return IsIptablesRuleOrdered("filter", "INPUT", IptablesRuleMatch{
		Target:   "DROP",
		Prot:     "icmp",
		Src:      peerPub,
		Contains: []string{"icmptype 8"},
	}, "NFQUEUE", icmpShadowMatchers())
}

func ApplyOuterICMPNoTrack(peerPub string) {
	if ValidateIPv4(peerPub) {
		applyRawNoTrack(peerPub)
		_ = EnsureIptablesTopRule("filter", "INPUT", "-s", peerPub, "-p", "icmp", "--icmp-type", "echo-reply", "-j", "ACCEPT")
	}
}

func ClearICMPDropRule(peerPub string) {
	if ValidateIPv4(peerPub) {
		DeleteIptablesRuleAll("raw", "PREROUTING", "-s", peerPub, "-p", "icmp", "-j", "CT", "--notrack")
		DeleteIptablesRuleAll("raw", "OUTPUT", "-d", peerPub, "-p", "icmp", "-j", "CT", "--notrack")
		DeleteIptablesRuleAll("raw", "PREROUTING", "-s", peerPub, "-p", "icmp", "-j", "NOTRACK")
		DeleteIptablesRuleAll("raw", "OUTPUT", "-d", peerPub, "-p", "icmp", "-j", "NOTRACK")
		DeleteIptablesRuleAll("filter", "INPUT", "-s", peerPub, "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP")
		DeleteIptablesRuleAll("filter", "INPUT", "-s", peerPub, "-p", "icmp", "--icmp-type", "echo-reply", "-j", "ACCEPT")
	}
}

func writeInnerWGFiles(role string, tun config.TunnelConfig, dataDir string) (string, error) {
	iwg := tun.InnerWG
	dev := iwg.Dev
	if dev == "" {
		dev = "wgtun0"
	}
	if !ValidateInterface(dev) {
		return "", fmt.Errorf("invalid inner wg interface")
	}
	if err := os.MkdirAll("/etc/wireguard", 0700); err != nil {
		return "", err
	}

	binPath := ResolvePanelBinPath()
	postUp := fmt.Sprintf("%s --apply-routing --data-dir %s || true", binPath, dataDir)
	pskLine := ""
	if ValidateWGKey(iwg.PSK) {
		pskLine = fmt.Sprintf("PresharedKey = %s\n", iwg.PSK)
	}

	var conf string
	if role == "turkey" {
		conf = fmt.Sprintf(`[Interface]
Address = %s/24
ListenPort = %d
PrivateKey = %s
MTU = %d
Table = off
PostUp = %s

[Peer]
PublicKey = %s
%sAllowedIPs = %s/32, %s
`, iwg.TunTrIP, iwg.Port, iwg.TurkeyPriv, iwg.MTU, postUp, iwg.IranPub, pskLine, iwg.TunIrIP, tun.WGSubnet)
		if err := EnsureIptablesTopRule("filter", "INPUT", "-i", tun.TunDev, "-p", "udp", "--dport", strconv.Itoa(iwg.Port), "-j", "ACCEPT"); err != nil {
			return "", fmt.Errorf("failed opening inner WG INPUT rule: %w", err)
		}
	} else {
		conf = fmt.Sprintf(`[Interface]
Address = %s/24
PrivateKey = %s
MTU = %d
Table = off
PostUp = %s

[Peer]
PublicKey = %s
%sEndpoint = %s:%d
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 20
`, iwg.TunIrIP, iwg.IranPriv, iwg.MTU, postUp, iwg.TurkeyPub, pskLine, tun.TunTrIP, iwg.Port)
	}

	confPath := filepath.Join("/etc/wireguard", dev+".conf")
	if err := config.WriteFileAtomicSync(confPath, []byte(conf), 0600); err != nil {
		return "", err
	}

	dropInDir := fmt.Sprintf("/etc/systemd/system/wg-quick@%s.service.d", dev)
	_ = os.MkdirAll(dropInDir, 0755)
	dropIn := fmt.Sprintf(`[Unit]
After=waterwall.service
PartOf=waterwall.service

[Service]
ExecStartPre=%s --wait-dev %s
`, binPath, tun.TunDev)
	_ = config.WriteFileAtomicSync(filepath.Join(dropInDir, "10-ww-order.conf"), []byte(dropIn), 0644)
	return dev, nil
}

func startInnerWGService(dev string) error {
	svc := "wg-quick@" + dev
	_, _ = RunCmd(10*time.Second, "systemctl", "enable", svc)
	if out, err := RunCmd(15*time.Second, "systemctl", "restart", svc); err != nil {
		return fmt.Errorf("failed starting encrypted inner transport %s: %s (%w)", svc, out, err)
	}
	return WaitForInterfaceOrCrash(dev, svc, "", 10*time.Second)
}

func StopInnerWG(dev string) {
	if dev == "" {
		dev = "wgtun0"
	}
	_, _ = RunCmd(10*time.Second, "systemctl", "disable", "--now", "wg-quick@"+dev)
	_ = os.Remove(filepath.Join("/etc/wireguard", dev+".conf"))
	_ = os.RemoveAll(fmt.Sprintf("/etc/systemd/system/wg-quick@%s.service.d", dev))
}

func DeployWaterWall(wwDir, dataDir, role string, tun config.TunnelConfig, localSrcIP, peerPub, wanIF string) error {
	unlock := lockNetOpsDeploy()
	defer unlock()
	return deployWaterWallLocked(wwDir, dataDir, role, tun, localSrcIP, peerPub, wanIF)
}

func deployWaterWallLocked(wwDir, dataDir, role string, tun config.TunnelConfig, localSrcIP, peerPub, wanIF string) error {
	if err := CheckWaterWallInstalled(wwDir); err != nil {
		return err
	}
	wwBin := filepath.Join(wwDir, "Waterwall")

	if _, err := ApplyGamingSysctl(); err != nil {
		return fmt.Errorf("sysctl error: %w", err)
	}
	if err := WriteWaterWallCore(wwDir); err != nil {
		return err
	}
	if !ValidateIPv4(localSrcIP) {
		localSrcIP = DetectWANLocalIP(wanIF)
	}
	if !ValidateIPv4(localSrcIP) {
		if role == "turkey" {
			localSrcIP = tun.DeployedNodeIP
		} else {
			localSrcIP = tun.IranIP
		}
	}

	tunnelJSON, err := RenderWaterWallPingJSON(role, tun, localSrcIP, peerPub)
	if err != nil {
		return err
	}
	if err := config.WriteFileAtomicSync(filepath.Join(wwDir, "configs", "tunnel.json"), []byte(tunnelJSON), 0600); err != nil {
		return err
	}

	if role == "turkey" {
		ApplyICMPDropRule(peerPub)
	} else {
		ApplyOuterICMPNoTrack(peerPub)
	}

	// Write wgtun0.conf & drop-in BEFORE starting waterwall.service (prevents Wants= first-deploy race!)
	innerDev, err := writeInnerWGFiles(role, tun, dataDir)
	if err != nil {
		return err
	}

	panelBin := ResolvePanelBinPath()
	// ExecStartPost (--prep-ww) waits for ww0 IPv4 + sets MTU + starts wg-quick@wgtun0 cleanly (no Wants= startup race!)
	unit := fmt.Sprintf(`[Unit]
Description=WaterWall Gaming Tunnel (Managed by ww-game-panel)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s
ExecStartPost=-%s --prep-ww --data-dir %s
Restart=always
RestartSec=3
Nice=-10
OOMScoreAdjust=-500
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, wwDir, wwBin, panelBin, dataDir)

	if err := config.WriteFileAtomicSync("/etc/systemd/system/waterwall.service", []byte(unit), 0644); err != nil {
		return err
	}
	_, _ = RunCmd(10*time.Second, "systemctl", "daemon-reload")
	_, _ = RunCmd(10*time.Second, "systemctl", "enable", "waterwall.service")
	if out, err := RunCmd(15*time.Second, "systemctl", "restart", "waterwall.service"); err != nil {
		return fmt.Errorf("failed to start waterwall.service: %s (%w)", out, err)
	}

	coreLog := filepath.Join(wwDir, "log", "core.log")
	if err := WaitForInterfaceAddr(tun.TunDev, "waterwall.service", coreLog, 15*time.Second); err != nil {
		return err
	}
	_, _ = RunCmd(5*time.Second, "ip", "link", "set", "dev", tun.TunDev, "up", "mtu", strconv.Itoa(tun.TunMTU), "txqueuelen", "1000")

	if err := startInnerWGService(innerDev); err != nil {
		return err
	}
	ZeroAllRPFilters()

	routeDev := tun.RouteDev
	if routeDev == "" {
		routeDev = innerDev
	}
	return applyTunnelRoutingLocked(role, routeDev, tun.TunDev, tun.InnerWG.TunTrIP, tun.WGSubnet, wanIF)
}

// QuickRestartWaterWall restarts waterwall + wgtun0 and immediately restores routing/qdisc inside the same deploy lock
// (prevents any unrouted window caused by PostUp --apply-routing skipping while deploy.lock is held).
func QuickRestartWaterWall(wwDir, role string, tun config.TunnelConfig, wanIF string) error {
	unlock := lockNetOpsDeploy()
	defer unlock()
	innerDev := tun.InnerWG.Dev
	if innerDev == "" {
		innerDev = "wgtun0"
	}
	// Stop inner wgtun0 first so PartOf=waterwall.service does NOT trigger a premature double restart before ww0 MTU is set!
	_, _ = RunCmd(10*time.Second, "systemctl", "stop", "wg-quick@"+innerDev)
	if out, err := RunCmd(15*time.Second, "systemctl", "restart", "waterwall.service"); err != nil {
		return fmt.Errorf("waterwall restart failed: %s (%w)", out, err)
	}
	coreLog := filepath.Join(wwDir, "log", "core.log")
	if err := WaitForInterfaceAddr(tun.TunDev, "waterwall.service", coreLog, 15*time.Second); err != nil {
		return err
	}
	_, _ = RunCmd(5*time.Second, "ip", "link", "set", "dev", tun.TunDev, "up", "mtu", strconv.Itoa(tun.TunMTU), "txqueuelen", "1000")
	if out, err := RunCmd(15*time.Second, "systemctl", "start", "wg-quick@"+innerDev); err != nil {
		return fmt.Errorf("wgtun0 start failed: %s (%w)", out, err)
	}
	ZeroAllRPFilters()
	routeDev := tun.RouteDev
	if routeDev == "" {
		routeDev = innerDev
	}
	trIP := tun.InnerWG.TunTrIP
	if trIP == "" {
		trIP = tun.TunTrIP
	}
	if wanIF == "" || !InterfaceExists(wanIF) {
		wanIF = DetectWANInterface()
	}
	return applyTunnelRoutingLocked(role, routeDev, tun.TunDev, trIP, tun.WGSubnet, wanIF)
}

func StopWaterWall(innerDev string) {
	unlock := lockNetOpsDeploy()
	defer unlock()
	StopInnerWG(innerDev)
	_, _ = RunCmd(10*time.Second, "systemctl", "disable", "--now", "waterwall.service")
}

func CleanupEngineRules(role, wgDev, wgSubnet, wanIF, oldPeerIP string, oldPorts []int, oldDevs ...string) {
	unlock := lockNetOps()
	defer unlock()
	cleanupEngineRulesLocked(role, wgDev, wgSubnet, wanIF, oldPeerIP, oldPorts, oldDevs...)
}

func cleanupEngineRulesLocked(role, wgDev, wgSubnet, wanIF, oldPeerIP string, oldPorts []int, oldDevs ...string) {
	if oldPeerIP != "" {
		ClearICMPDropRule(oldPeerIP)
	}
	seenDev := make(map[string]bool, len(oldDevs))
	for _, dev := range oldDevs {
		if dev == "" || seenDev[dev] || !ValidateInterface(dev) {
			continue
		}
		seenDev[dev] = true
		if role == "turkey" {
			if wgSubnet != "" {
				_, _ = RunCmd(4*time.Second, "ip", "route", "del", wgSubnet, "dev", dev)
			}
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", dev, "-j", "ACCEPT")
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", dev, "-d", "169.254.169.254/32", "-j", "DROP")
			DeleteIptablesRuleAll("filter", "FORWARD", "-o", dev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
			DeleteIptablesRuleAll("mangle", "FORWARD", "-i", dev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
			DeleteIptablesRuleAll("mangle", "FORWARD", "-o", dev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
			for _, p := range oldPorts {
				if ValidatePort(p) {
					DeleteIptablesRuleAll("filter", "INPUT", "-i", dev, "-p", "udp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
				}
			}
		} else {
			if wgDev != "" {
				DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-o", dev, "-j", "ACCEPT")
				DeleteIptablesRuleAll("filter", "FORWARD", "-i", dev, "-o", wgDev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
				DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-o", dev, "-m", "set", "!", "--match-set", IPSetName, "dst", "-j", "DROP")
			}
		}
	}
	if role == "turkey" {
		for _, p := range oldPorts {
			if ValidatePort(p) {
				DeleteIptablesRuleAll("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
				if oldPeerIP != "" {
					DeleteIptablesRuleAll("filter", "INPUT", "-s", oldPeerIP, "-p", "udp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
				}
			}
		}
		if wanIF != "" {
			if wgSubnet != "" {
				DeleteIptablesRuleAll("nat", "POSTROUTING", "-s", wgSubnet, "-o", wanIF, "-j", "MASQUERADE")
			}
			DeleteIptablesRuleAll("nat", "POSTROUTING", "-s", "10.200.0.0/24", "-o", wanIF, "-j", "MASQUERADE")
			DeleteIptablesRuleAll("nat", "POSTROUTING", "-s", "10.201.0.0/24", "-o", wanIF, "-j", "MASQUERADE")
		}
	}
	if role == "iran" {
		for _, p := range oldPorts {
			if ValidatePort(p) {
				DeleteIptablesRuleAll("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
			}
		}
		if wgDev != "" {
			DeleteIptablesRuleAll("filter", "INPUT", "-i", wgDev, "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP")
			DeleteIptablesRuleAll("filter", "INPUT", "-i", wgDev, "-p", "tcp", "-j", "DROP")
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-o", wgDev, "-j", "DROP")
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-d", "169.254.169.254/32", "-j", "DROP")
			DeleteIptablesRuleAll("mangle", "FORWARD", "-i", wgDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
			DeleteIptablesRuleAll("mangle", "FORWARD", "-o", wgDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
			for i := 0; i < 10; i++ {
				if _, err := RunCmd(3*time.Second, "ip6tables", "-w", "5", "-D", "FORWARD", "-i", wgDev, "-j", "DROP"); err != nil {
					break
				}
			}
		}
		if wgSubnet != "" {
			for i := 0; i < 10; i++ {
				if _, err := RunCmd(3*time.Second, "ip", "rule", "del", "from", wgSubnet, "lookup", "200"); err != nil {
					break
				}
			}
			for i := 0; i < 10; i++ {
				if _, err := RunCmd(3*time.Second, "ip", "rule", "del", "from", wgSubnet, "unreachable"); err != nil {
					break
				}
			}
			for i := 0; i < 10; i++ {
				if _, err := RunCmd(3*time.Second, "ip", "rule", "del", "to", wgSubnet, "lookup", "main"); err != nil {
					break
				}
			}
			_, _ = RunCmd(3*time.Second, "ip", "route", "flush", "table", "200")
		}
	}
}

func ApplyTunnelRouting(role, routeDev, outerDev, tunTrIP, wgSubnet, wanIF string) error {
	unlock := lockNetOps()
	defer unlock()
	return applyTunnelRoutingLocked(role, routeDev, outerDev, tunTrIP, wgSubnet, wanIF)
}

func applyTunnelRoutingLocked(role, routeDev, outerDev, tunTrIP, wgSubnet, wanIF string) error {
	ApplyQdisc(routeDev, "tun")
	if outerDev != "" && outerDev != routeDev {
		ApplyQdisc(outerDev, "outer")
	}
	if wanIF != "" {
		ApplyQdisc(wanIF, "wan")
	}

	if role == "turkey" {
		if _, err := RunCmd(5*time.Second, "ip", "route", "replace", wgSubnet, "dev", routeDev); err != nil {
			return fmt.Errorf("return route failed: %w", err)
		}
		tunNet := subnet24Of(tunTrIP)
		if err := EnsureIptablesRule("nat", "POSTROUTING", "-s", wgSubnet, "-o", wanIF, "-j", "MASQUERADE"); err != nil {
			return fmt.Errorf("NAT MASQUERADE failed: %w", err)
		}
		_ = EnsureIptablesRule("nat", "POSTROUTING", "-s", tunNet, "-o", wanIF, "-j", "MASQUERADE")
		_ = EnsureIptablesTopRule("mangle", "FORWARD", "-i", routeDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
		_ = EnsureIptablesTopRule("mangle", "FORWARD", "-o", routeDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
		_ = EnsureIptablesTopRule("filter", "FORWARD", "-o", routeDev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
		if err := EnsureIptablesTopRule("filter", "FORWARD", "-i", routeDev, "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("FORWARD rule failed: %w", err)
		}
		// Force Cloud Metadata DROP strictly ABOVE FORWARD ACCEPT!
		_ = ForceIptablesTopRule("filter", "FORWARD", "-i", routeDev, "-d", "169.254.169.254/32", "-j", "DROP")
	} else {
		if _, err := RunCmd(5*time.Second, "ip", "route", "replace", "default", "dev", routeDev, "table", "200"); err != nil {
			return fmt.Errorf("table 200 route failed: %w", err)
		}
		rules, _ := RunCmd(3*time.Second, "ip", "rule", "show")
		if !strings.Contains(rules, "to "+wgSubnet+" lookup main") {
			_, _ = RunCmd(5*time.Second, "ip", "rule", "add", "to", wgSubnet, "lookup", "main", "priority", "90")
		}
		if !strings.Contains(rules, "from "+wgSubnet+" lookup 200") {
			if _, err := RunCmd(5*time.Second, "ip", "rule", "add", "from", wgSubnet, "lookup", "200", "priority", "100"); err != nil {
				return fmt.Errorf("ip rule table 200 failed: %w", err)
			}
		}
		if !strings.Contains(rules, "from "+wgSubnet+" unreachable") {
			_, _ = RunCmd(5*time.Second, "ip", "rule", "add", "from", wgSubnet, "unreachable", "priority", "110")
		}
	}
	return nil
}

// ApplySavedRoutingHook runs inside main.go --apply-routing.
// Waits for tunnel interfaces BEFORE taking net.lock so boot hooks (--prep-ww & --apply-routing) never block each other!
func ApplySavedRoutingHook(st config.State) error {
	if !st.Tunnel.Deployed || IsDeployLockHeld() {
		return nil
	}
	tun := st.Tunnel
	routeDev := tun.RouteDev
	tunTrIP := tun.TunTrIP
	if tun.Engine != "amneziawg" {
		if routeDev == "" {
			routeDev = tun.InnerWG.Dev
		}
		if routeDev == "" {
			routeDev = "wgtun0"
		}
		if tun.InnerWG.TunTrIP != "" {
			tunTrIP = tun.InnerWG.TunTrIP
		}
	} else if routeDev == "" {
		routeDev = "awg0"
	}

	if tun.TunDev != "" {
		_ = WaitForInterface(tun.TunDev, 8*time.Second)
	}
	if routeDev != "" && routeDev != tun.TunDev {
		_ = WaitForInterface(routeDev, 8*time.Second)
	}

	skip, unlock := AcquireHookLock()
	if skip {
		return nil
	}
	defer unlock()

	if _, err := ApplyGamingSysctl(); err != nil {
		return err
	}
	if tun.TunDev != "" && tun.TunMTU >= 1280 && InterfaceExists(tun.TunDev) {
		_, _ = RunCmd(5*time.Second, "ip", "link", "set", "dev", tun.TunDev, "up", "mtu", strconv.Itoa(tun.TunMTU), "txqueuelen", "1000")
	}
	ZeroAllRPFilters()

	if st.Mode == "node" {
		wan := st.NodeWAN
		if wan == "" || !InterfaceExists(wan) {
			wan = DetectWANInterface()
		}
		if tun.Engine == "waterwall-ping" {
			ApplyICMPDropRule(tun.IranIP)
			if ValidatePort(tun.InnerWG.Port) {
				_ = EnsureIptablesTopRule("filter", "INPUT", "-i", tun.TunDev, "-p", "udp", "--dport", strconv.Itoa(tun.InnerWG.Port), "-j", "ACCEPT")
			}
		} else if tun.Engine == "amneziawg" && ValidatePort(tun.AWG.Port) {
			if ValidateIPv4(tun.IranIP) {
				_ = EnsureIptablesTopRule("filter", "INPUT", "-s", tun.IranIP, "-p", "udp", "--dport", strconv.Itoa(tun.AWG.Port), "-j", "ACCEPT")
			} else {
				_ = EnsureIptablesTopRule("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(tun.AWG.Port), "-j", "ACCEPT")
			}
		}
		return applyTunnelRoutingLocked("turkey", routeDev, tun.TunDev, tunTrIP, tun.WGSubnet, wan)
	}

	wan := tun.IranWAN
	if wan == "" || !InterfaceExists(wan) {
		wan = DetectWANInterface()
	}
	if tun.Engine == "waterwall-ping" && tun.DeployedNodeIP != "" {
		ApplyOuterICMPNoTrack(tun.DeployedNodeIP)
	}
	if err := applyTunnelRoutingLocked("iran", routeDev, tun.TunDev, tunTrIP, tun.WGSubnet, wan); err != nil {
		return err
	}
	applyWGForwardingRulesLocked(tun.WGDev, routeDev, tun.WGPort, st.SplitLock, st.GameSubnets)
	return nil
}

// CheckAndHealRouting verifies routing (including priority 90/100/110), rp_filter, iptables rules AND ipset membership.
func CheckAndHealRouting(role, routeDev, outerDev, tunTrIP, wgDev, wgSubnet, wanIF string, wgPort int, splitLock bool, subnets []string) (bool, error) {
	unlock := lockNetOps()
	defer unlock()

	if !InterfaceExists(routeDev) {
		return false, nil
	}
	if wanIF == "" || !InterfaceExists(wanIF) {
		wanIF = DetectWANInterface()
	}
	rpOK := AllRPFiltersZero()

	if role == "iran" {
		rules, _ := RunCmd(3*time.Second, "ip", "rule", "show")
		routes, _ := RunCmd(3*time.Second, "ip", "route", "show", "table", "200")
		hasPBR := strings.Contains(rules, "to "+wgSubnet+" lookup main") &&
			strings.Contains(rules, "from "+wgSubnet+" lookup 200") &&
			strings.Contains(rules, "from "+wgSubnet+" unreachable") &&
			strings.Contains(routes, "dev "+routeDev)
		hasFwd := true
		hasInput := true
		hasLock := true
		if wgDev != "" {
			outAccept := IptablesRuleMatch{Target: "ACCEPT", InIF: wgDev, OutIF: routeDev}
			hasFwd = CheckIptablesRule("filter", "FORWARD", "-i", wgDev, "-o", routeDev, "-j", "ACCEPT") &&
				IsIptablesRuleAboveAccept("filter", "FORWARD", IptablesRuleMatch{Target: "DROP", InIF: wgDev, Dest: "169.254.169.254"}, outAccept) &&
				IsIptablesRuleAboveAccept("filter", "FORWARD", IptablesRuleMatch{Target: "DROP", InIF: wgDev, OutIF: wgDev}, outAccept) &&
				CheckIptablesRule("mangle", "FORWARD", "-i", wgDev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
			if ValidatePort(wgPort) {
				hasInput = CheckIptablesRule("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(wgPort), "-j", "ACCEPT") &&
					IsWGInputTCPDropOrdered(wgDev)
			}
			if splitLock {
				hasLock = IsIptablesRuleAboveAccept("filter", "FORWARD", IptablesRuleMatch{Target: "DROP", InIF: wgDev, OutIF: routeDev, Contains: []string{IPSetName}}, outAccept) && IPSetHasEntries()
			}
		}
		if !rpOK || !hasPBR || !hasFwd || !hasInput || !hasLock {
			ZeroAllRPFilters()
			err := applyTunnelRoutingLocked(role, routeDev, outerDev, tunTrIP, wgSubnet, wanIF)
			if wgDev != "" {
				applyWGForwardingRulesLocked(wgDev, routeDev, wgPort, splitLock, subnets)
			}
			return true, err
		}
	} else {
		routes, _ := RunCmd(3*time.Second, "ip", "route", "show", wgSubnet)
		hasRoute := strings.Contains(routes, "dev "+routeDev)
		hasNAT := CheckIptablesRule("nat", "POSTROUTING", "-s", wgSubnet, "-o", wanIF, "-j", "MASQUERADE")
		hasFwd := CheckIptablesRule("filter", "FORWARD", "-i", routeDev, "-j", "ACCEPT")
		hasEst := CheckIptablesRule("filter", "FORWARD", "-o", routeDev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
		hasMeta := IsIptablesRuleAboveAccept("filter", "FORWARD",
			IptablesRuleMatch{Target: "DROP", InIF: routeDev, Dest: "169.254.169.254"},
			IptablesRuleMatch{Target: "ACCEPT", InIF: routeDev})
		if !rpOK || !hasRoute || !hasNAT || !hasFwd || !hasEst || !hasMeta {
			ZeroAllRPFilters()
			err := applyTunnelRoutingLocked(role, routeDev, outerDev, tunTrIP, wgSubnet, wanIF)
			return true, err
		}
	}
	return false, nil
}

func subnet24Of(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
	}
	return "10.201.0.0/24"
}
