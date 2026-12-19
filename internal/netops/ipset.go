package netops

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"ww-game-panel/internal/config"
)

const IPSetName = "ww_game_ips"

func IPSetHasEntries() bool {
	out, err := RunCmd(3*time.Second, "ipset", "list", "-t", IPSetName)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Number of entries:") {
			n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Number of entries:")))
			return n > 0
		}
	}
	return false
}

func SyncIPSetAtomic(subnets []string) error {
	unlock := lockNetOps()
	defer unlock()
	return syncIPSetAtomicLocked(subnets)
}

func syncIPSetAtomicLocked(subnets []string) error {
	tmpSet := IPSetName + "_" + config.RandomHex(3)
	_, _ = RunCmd(5*time.Second, "ipset", "create", IPSetName, "hash:net", "maxelem", "65536", "-exist")

	var batch strings.Builder
	batch.WriteString(fmt.Sprintf("create %s hash:net maxelem 65536 -exist\n", tmpSet))
	for _, raw := range subnets {
		cidr, err := NormalizeCIDR(raw)
		if err != nil {
			continue
		}
		batch.WriteString(fmt.Sprintf("add %s %s -exist\n", tmpSet, cidr))
	}

	if out, err := RunCmdWithStdin(10*time.Second, batch.String(), "ipset", "restore"); err != nil {
		_, _ = RunCmd(4*time.Second, "ipset", "destroy", tmpSet)
		return fmt.Errorf("ipset restore failed: %s (%w)", out, err)
	}
	defer func() { _, _ = RunCmd(4*time.Second, "ipset", "destroy", tmpSet) }()

	if out, err := RunCmd(5*time.Second, "ipset", "swap", tmpSet, IPSetName); err != nil {
		return fmt.Errorf("ipset swap failed: %s (%w)", out, err)
	}
	return nil
}

func ApplySplitLock(wgDev, routeDev string, enabled bool, subnets []string) error {
	unlock := lockNetOps()
	defer unlock()
	return applySplitLockLocked(wgDev, routeDev, enabled, subnets)
}

func applySplitLockLocked(wgDev, routeDev string, enabled bool, subnets []string) error {
	if !ValidateInterface(wgDev) || !ValidateInterface(routeDev) {
		return nil
	}
	if !enabled {
		for _, dev := range []string{routeDev, "wgtun0", "ww0", "awg0"} {
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-o", dev, "-m", "set", "!", "--match-set", IPSetName, "dst", "-j", "DROP")
		}
		return nil
	}
	if err := syncIPSetAtomicLocked(subnets); err != nil {
		return err
	}
	for _, dev := range []string{"wgtun0", "ww0", "awg0"} {
		if dev != routeDev {
			DeleteIptablesRuleAll("filter", "FORWARD", "-i", wgDev, "-o", dev, "-m", "set", "!", "--match-set", IPSetName, "dst", "-j", "DROP")
		}
	}
	// Preserve blocked_packets counter if ipset DROP for this exact directional pair sits strictly above ACCEPT!
	if IsIptablesRuleAboveAccept("filter", "FORWARD",
		IptablesRuleMatch{Target: "DROP", InIF: wgDev, OutIF: routeDev, Contains: []string{IPSetName}},
		IptablesRuleMatch{Target: "ACCEPT", InIF: wgDev, OutIF: routeDev}) {
		return nil
	}
	return ForceIptablesTopRule("filter", "FORWARD", "-i", wgDev, "-o", routeDev, "-m", "set", "!", "--match-set", IPSetName, "dst", "-j", "DROP")
}

func BlockedPacketCount() uint64 {
	out, err := runIptables("-t", "filter", "-nvxL", "FORWARD")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, IPSetName) && strings.Contains(line, "DROP") {
			fields := strings.Fields(line)
			if len(fields) >= 1 {
				n, _ := strconv.ParseUint(fields[0], 10, 64)
				return n
			}
		}
	}
	return 0
}

var reDstIP = regexp.MustCompile(`dst=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)

// DiscoverSubnetsFromConntrack filters [UNREPLIED] blocked flows and excludes own server IPs.
func DiscoverSubnetsFromConntrack(ctx context.Context, playerIP string, durationSec int, udpOnly bool, excludeIPs ...string) ([]string, error) {
	if !ValidateIPv4(playerIP) {
		return nil, fmt.Errorf("invalid player IPv4")
	}
	if _, err := RunCmd(3*time.Second, "which", "conntrack"); err != nil {
		return nil, fmt.Errorf("ابزار conntrack روی سرور نصب نیست (apt install -y conntrack)")
	}
	if durationSec < 5 {
		durationSec = 5
	}
	if durationSec > 60 {
		durationSec = 60
	}

	excluded := make(map[string]bool, len(excludeIPs))
	for _, ex := range excludeIPs {
		if ValidateIPv4(ex) {
			excluded[ex] = true
		}
	}

	args := []string{"-L", "-s", playerIP}
	if udpOnly {
		args = append(args, "-p", "udp")
	}

	seen := make(map[string]bool)
	end := time.Now().Add(time.Duration(durationSec) * time.Second)
	firstRun := true
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		out, err := RunCmdCtx(ctx, 4*time.Second, "", "conntrack", args...)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if firstRun && !strings.Contains(strings.ToLower(out), "0 flow") {
				return nil, fmt.Errorf("خطا در اجرای conntrack: %s (%w)", out, err)
			}
		} else {
			for _, line := range strings.Split(out, "\n") {
				// Skip blocked/unreplied flows so SplitLock drops never pollute discovered game ranges
				if strings.Contains(line, "[UNREPLIED]") {
					continue
				}
				// Take ONLY the first dst= (original outbound destination, ignoring reply tuple)
				m := reDstIP.FindStringSubmatch(line)
				if len(m) < 2 {
					continue
				}
				if excluded[m[1]] {
					continue
				}
				ip := net.ParseIP(m[1]).To4()
				if ip == nil || IsDisallowedSSRFIP(ip) {
					continue
				}
				subnet := fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
				seen[subnet] = true
			}
		}
		firstRun = false
		if !time.Now().Before(end) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}

	list := make([]string, 0, len(seen))
	for s := range seen {
		list = append(list, s)
	}
	sort.Strings(list)
	return list, nil
}
