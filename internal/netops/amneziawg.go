package netops

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"ww-game-panel/internal/config"
)

var (
	awgCacheMu   sync.Mutex
	awgCachedOK  bool
	awgCheckedAt time.Time
)

func randRange(min, max uint32) uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint32(b[:])
	return min + (v % (max - min + 1))
}

func GenerateAmneziaParams(port int) (config.AmneziaParams, error) {
	if !ValidatePort(port) {
		port = 41523
	}
	irPriv, irPub, err := GenerateWGKeypair()
	if err != nil {
		return config.AmneziaParams{}, fmt.Errorf("failed generating Iran keypair: %w", err)
	}
	trPriv, trPub, err := GenerateWGKeypair()
	if err != nil {
		return config.AmneziaParams{}, fmt.Errorf("failed generating Turkey keypair: %w", err)
	}
	psk, _ := GenerateWGPSK()

	s1 := int(randRange(20, 60))
	s2 := int(randRange(40, 100))
	if s1+56 == s2 {
		s2 += 5
	}

	return config.AmneziaParams{
		Port:       port,
		Jc:         int(randRange(3, 5)),
		Jmin:       int(randRange(35, 50)),
		Jmax:       int(randRange(65, 90)),
		S1:         s1,
		S2:         s2,
		H1:         randRange(100000000, 499999999),
		H2:         randRange(500000000, 999999999),
		H3:         randRange(1000000000, 1499999999),
		H4:         randRange(1500000000, 2099999999),
		PSK:        psk,
		IranPriv:   irPriv,
		IranPub:    irPub,
		TurkeyPriv: trPriv,
		TurkeyPub:  trPub,
	}, nil
}

func CheckAmneziaInstalled() error {
	if _, err := RunCmd(5*time.Second, "which", "awg-quick"); err != nil {
		return fmt.Errorf("awg-quick is not installed (install via ppa:amnezia/ppa on Ubuntu)")
	}
	if _, err := os.Stat("/sys/module/amneziawg"); err == nil {
		return nil
	}
	if out, err := RunCmd(5*time.Second, "modprobe", "amneziawg"); err != nil {
		return fmt.Errorf("amneziawg kernel module failed to load (%s): check linux-headers and DKMS status", out)
	}
	return nil
}

func CheckAmneziaInstalledCached() bool {
	awgCacheMu.Lock()
	defer awgCacheMu.Unlock()
	if time.Since(awgCheckedAt) < 60*time.Second {
		return awgCachedOK
	}
	awgCachedOK = (CheckAmneziaInstalled() == nil)
	awgCheckedAt = time.Now()
	return awgCachedOK
}

func DeployAmneziaWG(dataDir, role string, tun config.TunnelConfig, turkeyIP, wanIF string) error {
	unlock := lockNetOpsDeploy()
	defer unlock()

	if err := CheckAmneziaInstalled(); err != nil {
		return err
	}
	if _, err := ApplyGamingSysctl(); err != nil {
		return err
	}

	confDir := "/etc/amnezia/amneziawg"
	if err := os.MkdirAll(confDir, 0700); err != nil {
		return err
	}

	awg := tun.AWG
	dev := tun.TunDev
	if dev == "" {
		dev = "awg0"
	}

	postUp := fmt.Sprintf("%s --apply-routing --data-dir %s || true", ResolvePanelBinPath(), dataDir)
	pskLine := ""
	if ValidateWGKey(awg.PSK) {
		pskLine = fmt.Sprintf("PresharedKey = %s\n", awg.PSK)
	}

	var conf string
	if role == "turkey" {
		conf = fmt.Sprintf(`[Interface]
Address = %s/24
ListenPort = %d
PrivateKey = %s
MTU = %d
Table = off
Jc = %d
Jmin = %d
Jmax = %d
S1 = %d
S2 = %d
H1 = %d
H2 = %d
H3 = %d
H4 = %d
PostUp = %s

[Peer]
PublicKey = %s
%sAllowedIPs = %s/32, %s
`, tun.TunTrIP, awg.Port, awg.TurkeyPriv, tun.TunMTU, awg.Jc, awg.Jmin, awg.Jmax, awg.S1, awg.S2, awg.H1, awg.H2, awg.H3, awg.H4, postUp, awg.IranPub, pskLine, tun.TunIrIP, tun.WGSubnet)
		if ValidateIPv4(tun.IranIP) {
			_ = EnsureIptablesTopRule("filter", "INPUT", "-s", tun.IranIP, "-p", "udp", "--dport", strconv.Itoa(awg.Port), "-j", "ACCEPT")
		} else {
			_ = EnsureIptablesTopRule("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(awg.Port), "-j", "ACCEPT")
		}
	} else {
		conf = fmt.Sprintf(`[Interface]
Address = %s/24
PrivateKey = %s
MTU = %d
Table = off
Jc = %d
Jmin = %d
Jmax = %d
S1 = %d
S2 = %d
H1 = %d
H2 = %d
H3 = %d
H4 = %d
PostUp = %s

[Peer]
PublicKey = %s
%sEndpoint = %s:%d
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 20
`, tun.TunIrIP, awg.IranPriv, tun.TunMTU, awg.Jc, awg.Jmin, awg.Jmax, awg.S1, awg.S2, awg.H1, awg.H2, awg.H3, awg.H4, postUp, awg.TurkeyPub, pskLine, turkeyIP, awg.Port)
	}

	confPath := filepath.Join(confDir, dev+".conf")
	if err := config.WriteFileAtomicSync(confPath, []byte(conf), 0600); err != nil {
		return err
	}

	svc := "awg-quick@" + dev
	_, _ = RunCmd(10*time.Second, "systemctl", "enable", svc)
	if out, err := RunCmd(15*time.Second, "systemctl", "restart", svc); err != nil {
		return fmt.Errorf("failed to start %s: %s (%w)", svc, out, err)
	}
	if err := WaitForInterfaceOrCrash(dev, svc, "", 10*time.Second); err != nil {
		return err
	}
	ZeroAllRPFilters()

	return applyTunnelRoutingLocked(role, dev, dev, tun.TunTrIP, tun.WGSubnet, wanIF)
}

func StopAmneziaWG(dev string) {
	unlock := lockNetOpsDeploy()
	defer unlock()
	if dev == "" {
		dev = "awg0"
	}
	if !ValidateInterface(dev) {
		return
	}
	_, _ = RunCmd(10*time.Second, "systemctl", "disable", "--now", "awg-quick@"+dev)
	_ = os.Remove(filepath.Join("/etc/amnezia/amneziawg", dev+".conf"))
}

// StopAmneziaWGForTunnel stops both a custom AmneziaWG TunDev (if any) and the default awg0.
func StopAmneziaWGForTunnel(tun config.TunnelConfig) {
	if tun.Engine == "amneziawg" && tun.TunDev != "" && tun.TunDev != "awg0" && ValidateInterface(tun.TunDev) {
		StopAmneziaWG(tun.TunDev)
	}
	StopAmneziaWG("awg0")
}
