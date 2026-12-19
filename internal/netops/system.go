package netops

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	IptablesComment = "ww-game-panel"
	maxCmdOutBytes  = 1 << 20 // 1MB output cap prevents OOM
)

var (
	deployLockPath = "/run/ww-game-panel.deploy.lock"
	netLockPath    = "/run/ww-game-panel.net.lock"
)

var OpMutex sync.Mutex

func openLockFile(path string) *os.File {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil
	}
	return f
}

func lockNetOps() func() {
	OpMutex.Lock()
	nf := openLockFile(netLockPath)
	if nf != nil {
		_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_EX)
	}
	return func() {
		if nf != nil {
			_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_UN)
			_ = nf.Close()
		}
		OpMutex.Unlock()
	}
}

func lockNetOpsDeploy() func() {
	OpMutex.Lock()
	df := openLockFile(deployLockPath)
	if df != nil {
		_ = syscall.Flock(int(df.Fd()), syscall.LOCK_EX)
	}
	nf := openLockFile(netLockPath)
	if nf != nil {
		_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_EX)
	}
	return func() {
		if nf != nil {
			_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_UN)
			_ = nf.Close()
		}
		if df != nil {
			_ = syscall.Flock(int(df.Fd()), syscall.LOCK_UN)
			_ = df.Close()
		}
		OpMutex.Unlock()
	}
}

// IsDeployLockHeld reports whether a Deploy/Stop/Restart holds an exclusive lock on deploy.lock.
func IsDeployLockHeld() bool {
	df := openLockFile(deployLockPath)
	if df == nil {
		return false
	}
	defer df.Close()
	if err := syscall.Flock(int(df.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(df.Fd()), syscall.LOCK_UN)
	return false
}

// AcquireHookLock checks deploy.lock NON-BLOCKING with LOCK_SH (shared among boot hooks,
// immediately skips if Deploy/Stop holds LOCK_EX), then acquires net.lock (LOCK_EX).
// Multiple boot hooks (--prep-ww & --apply-routing) NEVER skip each other, while Deploy is strictly exclusive!
func AcquireHookLock() (skip bool, unlock func()) {
	OpMutex.Lock()
	df := openLockFile(deployLockPath)
	if df != nil {
		if err := syscall.Flock(int(df.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			_ = df.Close()
			OpMutex.Unlock()
			return true, func() {}
		}
	}
	nf := openLockFile(netLockPath)
	if nf != nil {
		_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_EX)
	}
	return false, func() {
		if nf != nil {
			_ = syscall.Flock(int(nf.Fd()), syscall.LOCK_UN)
			_ = nf.Close()
		}
		if df != nil {
			_ = syscall.Flock(int(df.Fd()), syscall.LOCK_UN)
			_ = df.Close()
		}
		OpMutex.Unlock()
	}
}

func ResolvePanelBinPath() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		if realPath, rErr := filepath.EvalSymlinks(exe); rErr == nil && realPath != "" {
			exe = realPath
		}
		if strings.HasPrefix(exe, "/") && !strings.Contains(exe, "/tmp/") && !strings.Contains(exe, ".test") {
			return exe
		}
	}
	return "/usr/local/bin/ww-game-panel"
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

// RunCmdCtx executes with LC_ALL=C, process-group kill (Setpgid), WaitDelay=2s, and 1MB output cap.
func RunCmdCtx(parent context.Context, timeout time.Duration, stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out := &limitedBuffer{max: maxCmdOutBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return strings.TrimSpace(out.buf.String()), err
}

func RunCmd(timeout time.Duration, name string, args ...string) (string, error) {
	return RunCmdCtx(context.Background(), timeout, "", name, args...)
}

func RunCmdWithStdin(timeout time.Duration, stdin string, name string, args ...string) (string, error) {
	return RunCmdCtx(context.Background(), timeout, stdin, name, args...)
}

func InterfaceExists(dev string) bool {
	if !ValidateInterface(dev) {
		return false
	}
	_, err := os.Stat("/sys/class/net/" + dev)
	return err == nil
}

// DetectWANInterface uses kernel FIB lookup ("ip route get 1.1.1.1") first for multi-NIC accuracy.
func DetectWANInterface() string {
	if out, err := RunCmd(4*time.Second, "ip", "-4", "route", "get", "1.1.1.1"); err == nil {
		fields := strings.Fields(out)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" && ValidateInterface(fields[i+1]) {
				return fields[i+1]
			}
		}
	}
	out, err := RunCmd(5*time.Second, "ip", "route", "show", "default")
	if err != nil {
		return "eth0"
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" && ValidateInterface(fields[i+1]) {
				return fields[i+1]
			}
		}
	}
	return "eth0"
}

// DetectWANLocalIP honors explicit wanIF first; falls back to FIB lookup when wanIF is empty.
func DetectWANLocalIP(wanIF string) string {
	if wanIF != "" && ValidateInterface(wanIF) {
		if out, err := RunCmd(4*time.Second, "ip", "-4", "-o", "addr", "show", "dev", wanIF, "scope", "global"); err == nil {
			for _, line := range strings.Split(out, "\n") {
				fields := strings.Fields(line)
				for i := 0; i < len(fields)-1; i++ {
					if fields[i] == "inet" {
						ip := strings.Split(fields[i+1], "/")[0]
						if ValidateIPv4(ip) {
							return ip
						}
					}
				}
			}
		}
	}
	if out, err := RunCmd(4*time.Second, "ip", "-4", "route", "get", "1.1.1.1"); err == nil {
		fields := strings.Fields(out)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "src" && ValidateIPv4(fields[i+1]) {
				return fields[i+1]
			}
		}
	}
	return ""
}

func DetectPublicIP() string {
	// Force IPv4 (tcp4) so dual-stack VPSes never return an IPv6 address that fails ValidateIPv4!
	d := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	urls := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		ipStr := strings.TrimSpace(string(body))
		if ValidateIPv4(ipStr) && !IsDisallowedSSRFIP(net.ParseIP(ipStr)) {
			return ipStr
		}
	}
	localWAN := DetectWANLocalIP("")
	if ValidateIPv4(localWAN) && !IsDisallowedSSRFIP(net.ParseIP(localWAN)) {
		return localWAN
	}
	return ""
}

// CheckSubnetOverlap detects if any planned tunnel/WG subnet collides with directly connected host subnets
// (ignores broad /8-/15 cloud gateway routes so VPSes with 10.0.0.0/8 private routes are not falsely blocked).
func CheckSubnetOverlap(ignoreDevs map[string]bool, cidrs ...string) error {
	out, err := RunCmd(4*time.Second, "ip", "-4", "route", "show", "table", "main")
	if err != nil {
		return nil
	}
	type hostRoute struct {
		net *net.IPNet
		dev string
	}
	var routes []hostRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "default" {
			continue
		}
		dev := ""
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				dev = fields[i+1]
				break
			}
		}
		if ignoreDevs[dev] {
			continue
		}
		dst := fields[0]
		if !strings.Contains(dst, "/") {
			dst += "/32"
		}
		if _, ipn, pErr := net.ParseCIDR(dst); pErr == nil {
			ones, _ := ipn.Mask.Size()
			if ones < 16 {
				continue
			}
			routes = append(routes, hostRoute{net: ipn, dev: dev})
		}
	}
	for _, c := range cidrs {
		_, cand, pErr := net.ParseCIDR(c)
		if pErr != nil {
			continue
		}
		for _, hr := range routes {
			if hr.net.Contains(cand.IP) || cand.Contains(hr.net.IP) {
				return fmt.Errorf("زیرشبکه تانل %s با مسیر موجود شبکه سرور (%s dev %s) تداخل دارد", c, hr.net.String(), hr.dev)
			}
		}
	}
	return nil
}

// IsTimeSynced reports whether the OS clock is NTP-synchronized (protects against RTC forward-jump mass expiry).
func IsTimeSynced() bool {
	if _, err := os.Stat("/run/systemd/timesync/synchronized"); err == nil {
		return true
	}
	if out, err := RunCmd(2*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil {
		return strings.TrimSpace(out) == "yes"
	}
	return true // Fallback true when systemd-timedated is absent
}

var (
	qdiscOnce   sync.Once
	cachedQdisc string

	commentOnce sync.Once
	hasComment  bool
)

// DetectQdisc strictly verifies real kernel sch_cake availability (loadable module OR built-in =y)
// so cloud kernels with CONFIG_NET_SCH_CAKE=m (missing linux-modules-extra) safely fall back to fq_codel.
func DetectQdisc() string {
	qdiscOnce.Do(func() {
		_, _ = RunCmd(4*time.Second, "modprobe", "sch_cake")
		if _, sErr := os.Stat("/sys/module/sch_cake"); sErr == nil {
			cachedQdisc = "cake"
			return
		}
		rel := kernelRelease()
		builtIn := false
		if rel != "" {
			if b, err := os.ReadFile(filepath.Join("/lib/modules", rel, "modules.builtin")); err == nil && strings.Contains(string(b), "sch_cake.ko") {
				builtIn = true
			} else if cfg, err := os.ReadFile("/boot/config-" + rel); err == nil {
				for _, line := range strings.Split(string(cfg), "\n") {
					if strings.TrimSpace(line) == "CONFIG_NET_SCH_CAKE=y" {
						builtIn = true
						break
					}
				}
			}
		}
		if builtIn {
			out, _ := RunCmd(4*time.Second, "tc", "qdisc", "add", "dev", "lo", "root", "cake", "help")
			if strings.Contains(strings.ToLower(out), "bandwidth") || strings.Contains(strings.ToLower(out), "diffserv") {
				cachedQdisc = "cake"
				return
			}
		}
		cachedQdisc = "fq_codel"
	})
	return cachedQdisc
}

func kernelRelease() string {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

// supportsIptablesComment probes the actual kernel netfilter table (not just userspace --help)
// so restricted containers/kernels without xt_comment safely omit -m comment instead of failing every rule!
func supportsIptablesComment() bool {
	commentOnce.Do(func() {
		probe := func() bool {
			out, err := RunCmd(4*time.Second, "iptables", "-w", "5", "-t", "filter", "-C", "OUTPUT", "-m", "comment", "--comment", "__wwg_probe__", "-j", "RETURN")
			if err == nil {
				return true
			}
			low := strings.ToLower(out)
			return strings.Contains(low, "bad rule") || strings.Contains(low, "does a matching rule exist")
		}
		if probe() {
			hasComment = true
			return
		}
		_, _ = RunCmd(4*time.Second, "modprobe", "xt_comment")
		hasComment = probe()
	})
	return hasComment
}

func ZeroAllRPFilters() {
	if matches, err := filepath.Glob("/proc/sys/net/ipv4/conf/*/rp_filter"); err == nil {
		for _, p := range matches {
			_ = os.WriteFile(p, []byte("0\n"), 0644)
		}
	}
}

func AllRPFiltersZero() bool {
	matches, err := filepath.Glob("/proc/sys/net/ipv4/conf/*/rp_filter")
	if err != nil || len(matches) == 0 {
		return true
	}
	for _, p := range matches {
		if strings.Contains(p, "/lo/") {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "0" {
			return false
		}
	}
	return true
}

// ApplyGamingSysctl uses OOM-safe socket defaults (256KB default / 16MB max) + gaming UDP conntrack timeouts.
func ApplyGamingSysctl() (string, error) {
	qdisc := DetectQdisc()

	var mods []string
	if qdisc == "cake" {
		mods = append(mods, "sch_cake")
	}
	_, _ = RunCmd(5*time.Second, "modprobe", "tcp_bbr")
	ccLine := ""
	if avail, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); err == nil {
		if strings.Contains(string(avail), "bbr") {
			ccLine = "net.ipv4.tcp_congestion_control = bbr\n"
			mods = append(mods, "tcp_bbr")
		}
	}
	_, _ = RunCmd(5*time.Second, "modprobe", "nf_conntrack")
	if len(mods) > 0 {
		_ = os.MkdirAll("/etc/modules-load.d", 0755)
		_ = os.WriteFile("/etc/modules-load.d/ww-game-panel.conf", []byte(strings.Join(mods, "\n")+"\n"), 0644)
	}

	var ctLines strings.Builder
	if _, err := os.Stat("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		ctLines.WriteString("net.netfilter.nf_conntrack_max = 262144\n")
	}
	if _, err := os.Stat("/proc/sys/net/netfilter/nf_conntrack_udp_timeout"); err == nil {
		ctLines.WriteString("net.netfilter.nf_conntrack_udp_timeout = 20\n")
	}
	if _, err := os.Stat("/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream"); err == nil {
		ctLines.WriteString("net.netfilter.nf_conntrack_udp_timeout_stream = 60\n")
	}

	content := fmt.Sprintf(`net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.tcp_mtu_probing = 1
net.core.default_qdisc = %s
%s%snet.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.core.netdev_max_backlog = 16384
`, qdisc, ccLine, ctLines.String())

	if err := os.WriteFile("/etc/sysctl.d/99-ww-game-panel.conf", []byte(content), 0644); err != nil {
		return qdisc, err
	}
	_, _ = RunCmd(10*time.Second, "sysctl", "-p", "/etc/sysctl.d/99-ww-game-panel.conf")
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
	ZeroAllRPFilters()
	return qdisc, nil
}

// ApplyQdisc tunes tunnel/WG interfaces with CAKE while preserving lockless multi-queue ("mq") on WAN NICs.
func ApplyQdisc(dev, profile string) {
	if !ValidateInterface(dev) || !InterfaceExists(dev) {
		return
	}
	// Never replace lockless multi-queue ("mq") on multi-core WAN NICs with single-lock cake!
	if profile == "wan" {
		if cur, err := RunCmd(3*time.Second, "tc", "qdisc", "show", "dev", dev); err == nil && strings.Contains(cur, "qdisc mq ") {
			return
		}
		_, _ = RunCmd(5*time.Second, "tc", "qdisc", "replace", "dev", dev, "root", "fq_codel")
		return
	}
	qdisc := DetectQdisc()
	if qdisc == "cake" {
		var err error
		switch profile {
		case "outer":
			_, err = RunCmd(5*time.Second, "tc", "qdisc", "replace", "dev", dev, "root", "cake", "diffserv4", "flowblind")
		case "tun":
			_, err = RunCmd(5*time.Second, "tc", "qdisc", "replace", "dev", dev, "root", "cake", "diffserv4", "dual-srchost")
		case "wg":
			_, err = RunCmd(5*time.Second, "tc", "qdisc", "replace", "dev", dev, "root", "cake", "diffserv4", "dual-dsthost")
		}
		if err == nil {
			return
		}
	}
	_, _ = RunCmd(5*time.Second, "tc", "qdisc", "replace", "dev", dev, "root", "fq_codel")
}

func runIptables(args ...string) (string, error) {
	full := append([]string{"-w", "5"}, args...)
	return RunCmd(7*time.Second, "iptables", full...)
}

func withWWComment(ruleArgs []string) []string {
	if !supportsIptablesComment() {
		return ruleArgs
	}
	for i := 0; i < len(ruleArgs)-1; i++ {
		if ruleArgs[i] == "--comment" {
			return ruleArgs
		}
	}
	out := make([]string, 0, len(ruleArgs)+4)
	inserted := false
	for _, a := range ruleArgs {
		if a == "-j" && !inserted {
			out = append(out, "-m", "comment", "--comment", IptablesComment)
			inserted = true
		}
		out = append(out, a)
	}
	if !inserted {
		out = append(out, "-m", "comment", "--comment", IptablesComment)
	}
	return out
}

func EnsureIptablesTopRule(table, chain string, ruleArgs ...string) error {
	tagged := withWWComment(ruleArgs)
	checkArgs := append([]string{"-t", table, "-C", chain}, tagged...)
	if _, err := runIptables(checkArgs...); err == nil {
		return nil
	}
	insArgs := append([]string{"-t", table, "-I", chain, "1"}, tagged...)
	_, err := runIptables(insArgs...)
	return err
}

// ForceIptablesTopRule deletes any lower-priority copy and guarantees the rule sits at position 1
// (critical so security DROP rules always sit strictly ABOVE ACCEPT rules after firewall reloads).
func ForceIptablesTopRule(table, chain string, ruleArgs ...string) error {
	DeleteIptablesRuleAll(table, chain, ruleArgs...)
	tagged := withWWComment(ruleArgs)
	insArgs := append([]string{"-t", table, "-I", chain, "1"}, tagged...)
	_, err := runIptables(insArgs...)
	return err
}

func EnsureIptablesRule(table, chain string, ruleArgs ...string) error {
	tagged := withWWComment(ruleArgs)
	checkArgs := append([]string{"-t", table, "-C", chain}, tagged...)
	if _, err := runIptables(checkArgs...); err == nil {
		return nil
	}
	addArgs := append([]string{"-t", table, "-A", chain}, tagged...)
	_, err := runIptables(addArgs...)
	return err
}

func CheckIptablesRule(table, chain string, ruleArgs ...string) bool {
	tagged := withWWComment(ruleArgs)
	checkArgs := append([]string{"-t", table, "-C", chain}, tagged...)
	_, err := runIptables(checkArgs...)
	return err == nil
}

// IptablesRuleMatch describes exact column-aware match criteria for `iptables -n -v -L` output.
// Works across BOTH 9-column iptables-legacy (`pkts bytes target prot opt in out source destination`)
// and 8-column iptables-nft 1.8.9+ (`pkts bytes target prot in out source destination`) regardless of padding!
type IptablesRuleMatch struct {
	Target      string
	Prot        string
	InIF        string
	NotInIF     string
	OutIF       string
	Src         string
	Dest        string
	Contains    []string
	NotContains []string
}

type iptablesVerboseCols struct {
	target int
	prot   int
	inIF   int
	outIF  int
	src    int
	dest   int
	minLen int
}

func parseIptablesVerboseHeader(line string) (iptablesVerboseCols, bool) {
	fields := strings.Fields(line)
	cols := iptablesVerboseCols{target: -1, prot: -1, inIF: -1, outIF: -1, src: -1, dest: -1}
	for i, f := range fields {
		switch f {
		case "target":
			cols.target = i
		case "prot":
			cols.prot = i
		case "in":
			cols.inIF = i
		case "out":
			cols.outIF = i
		case "source":
			cols.src = i
		case "destination":
			cols.dest = i
		}
	}
	if cols.target < 0 || cols.inIF < 0 || cols.outIF < 0 || cols.dest < 0 {
		return cols, false
	}
	cols.minLen = cols.dest + 1
	return cols, true
}

func matchIptablesVerboseLine(line string, cols iptablesVerboseCols, m IptablesRuleMatch) bool {
	fields := strings.Fields(line)
	if len(fields) < cols.minLen {
		return false
	}
	if m.Target != "" && fields[cols.target] != m.Target {
		return false
	}
	if m.Prot != "" && cols.prot >= 0 {
		gotProt := strings.ToLower(fields[cols.prot])
		wantProt := strings.ToLower(m.Prot)
		protOK := gotProt == wantProt ||
			(wantProt == "tcp" && gotProt == "6") ||
			(wantProt == "udp" && gotProt == "17") ||
			(wantProt == "icmp" && gotProt == "1")
		if !protOK {
			return false
		}
	}
	if m.InIF != "" && fields[cols.inIF] != m.InIF {
		return false
	}
	if m.NotInIF != "" && fields[cols.inIF] == m.NotInIF {
		return false
	}
	if m.OutIF != "" && fields[cols.outIF] != m.OutIF {
		return false
	}
	if m.Src != "" && cols.src >= 0 && fields[cols.src] != m.Src {
		return false
	}
	if m.Dest != "" && fields[cols.dest] != m.Dest {
		return false
	}
	for _, tok := range m.Contains {
		if tok != "" && !strings.Contains(line, tok) {
			return false
		}
	}
	for _, tok := range m.NotContains {
		if tok != "" && strings.Contains(line, tok) {
			return false
		}
	}
	return true
}

// ParseIptablesVerboseTopMatch parses full `iptables -n -v -L` output and verifies rule #1 matches m.
func ParseIptablesVerboseTopMatch(output string, m IptablesRuleMatch) bool {
	lines := strings.Split(output, "\n")
	var cols iptablesVerboseCols
	headerIdx := -1
	for i, l := range lines {
		if c, ok := parseIptablesVerboseHeader(l); ok {
			cols = c
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		return false
	}
	for i := headerIdx + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		return matchIptablesVerboseLine(lines[i], cols, m)
	}
	return false
}

// ParseIptablesVerboseRuleAboveAccept parses full `iptables -n -v -L` output and verifies
// dropRule appears strictly above acceptRule using exact directional in/out/target/dest columns.
func ParseIptablesVerboseRuleAboveAccept(output string, dropRule, acceptRule IptablesRuleMatch) bool {
	lines := strings.Split(output, "\n")
	var cols iptablesVerboseCols
	headerIdx := -1
	for i, l := range lines {
		if c, ok := parseIptablesVerboseHeader(l); ok {
			cols = c
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		return false
	}
	dropIdx, acceptIdx := -1, -1
	for i := headerIdx + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		if dropIdx == -1 && matchIptablesVerboseLine(lines[i], cols, dropRule) {
			dropIdx = i
		}
		if acceptIdx == -1 && matchIptablesVerboseLine(lines[i], cols, acceptRule) {
			acceptIdx = i
		}
	}
	if dropIdx == -1 {
		return false
	}
	return acceptIdx == -1 || dropIdx < acceptIdx
}

// IsIptablesRuleAtTop checks line 1 of a chain (with -v so interfaces & IPs are visible).
func IsIptablesRuleAtTop(table, chain string, mustContain ...string) bool {
	out, err := runIptables("-t", table, "-n", "-v", "-L", chain, "1")
	if err != nil || out == "" {
		return false
	}
	for _, token := range mustContain {
		if token != "" && !strings.Contains(out, token) {
			return false
		}
	}
	return true
}

// IsIptablesRuleTopMatch checks rule #1 of a chain using column-aware parsing.
func IsIptablesRuleTopMatch(table, chain string, m IptablesRuleMatch) bool {
	out, err := runIptables("-t", table, "-n", "-v", "-L", chain)
	if err != nil {
		return false
	}
	return ParseIptablesVerboseTopMatch(out, m)
}

// ParseIptablesVerboseRuleOrdered verifies that rule exists strictly BELOW any rule matching belowTarget
// (e.g. WaterWall's "NFQUEUE") and strictly ABOVE every rule matching any entry in aboveAny.
// Returns (orderedOK, recommendedInsertPos1Based).
func ParseIptablesVerboseRuleOrdered(output string, rule IptablesRuleMatch, belowTarget string, aboveAny []IptablesRuleMatch) (bool, int) {
	lines := strings.Split(output, "\n")
	var cols iptablesVerboseCols
	headerIdx := -1
	for i, l := range lines {
		if c, ok := parseIptablesVerboseHeader(l); ok {
			cols = c
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		return false, 1
	}
	ruleNum := 0
	foundNum := 0
	lastBelowNum := 0
	firstAboveNum := 0
	for i := headerIdx + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		ruleNum++
		if belowTarget != "" && matchIptablesVerboseLine(lines[i], cols, IptablesRuleMatch{Target: belowTarget}) {
			lastBelowNum = ruleNum
		}
		if foundNum == 0 && matchIptablesVerboseLine(lines[i], cols, rule) {
			foundNum = ruleNum
		}
		if firstAboveNum == 0 {
			for _, am := range aboveAny {
				if matchIptablesVerboseLine(lines[i], cols, am) {
					firstAboveNum = ruleNum
					break
				}
			}
		}
	}
	insertPos := lastBelowNum + 1
	if foundNum == 0 {
		return false, insertPos
	}
	belowOK := lastBelowNum == 0 || foundNum > lastBelowNum
	aboveOK := firstAboveNum == 0 || foundNum < firstAboveNum
	return belowOK && aboveOK, insertPos
}

// IsIptablesRuleOrdered checks chain ordering relative to belowTarget (optional) and aboveAny matchers.
func IsIptablesRuleOrdered(table, chain string, rule IptablesRuleMatch, belowTarget string, aboveAny []IptablesRuleMatch) bool {
	out, err := runIptables("-t", table, "-n", "-v", "-L", chain)
	if err != nil {
		return false
	}
	ok, _ := ParseIptablesVerboseRuleOrdered(out, rule, belowTarget, aboveAny)
	return ok
}

// ForceIptablesRuleBelowTarget deletes existing copies and inserts the rule immediately BELOW
// all rules with belowTarget (e.g. NFQUEUE), or at position 1 if none exist.
func ForceIptablesRuleBelowTarget(table, chain, belowTarget string, ruleArgs ...string) error {
	DeleteIptablesRuleAll(table, chain, ruleArgs...)
	pos := 1
	if belowTarget != "" {
		if out, err := runIptables("-t", table, "-n", "-v", "-L", chain); err == nil {
			_, pos = ParseIptablesVerboseRuleOrdered(out, IptablesRuleMatch{}, belowTarget, nil)
		}
	}
	tagged := withWWComment(ruleArgs)
	insArgs := append([]string{"-t", table, "-I", chain, strconv.Itoa(pos)}, tagged...)
	_, err := runIptables(insArgs...)
	return err
}

// EnsureIptablesRuleBelowTarget ensures rule exists; if missing, inserts immediately below belowTarget.
func EnsureIptablesRuleBelowTarget(table, chain, belowTarget string, ruleArgs ...string) error {
	tagged := withWWComment(ruleArgs)
	checkArgs := append([]string{"-t", table, "-C", chain}, tagged...)
	if _, err := runIptables(checkArgs...); err == nil {
		return nil
	}
	return ForceIptablesRuleBelowTarget(table, chain, belowTarget, ruleArgs...)
}

// IsIptablesRuleAboveAccept verifies that dropRule exists strictly ABOVE acceptRule in table/chain.
func IsIptablesRuleAboveAccept(table, chain string, dropRule, acceptRule IptablesRuleMatch) bool {
	out, err := runIptables("-t", table, "-n", "-v", "-L", chain)
	if err != nil {
		return false
	}
	return ParseIptablesVerboseRuleAboveAccept(out, dropRule, acceptRule)
}

func DeleteIptablesRuleAll(table, chain string, ruleArgs ...string) {
	for _, variant := range [][]string{withWWComment(ruleArgs), ruleArgs} {
		delArgs := append([]string{"-t", table, "-D", chain}, variant...)
		for i := 0; i < 15; i++ {
			if _, err := runIptables(delArgs...); err != nil {
				break
			}
		}
	}
}

type PingResult struct {
	LossPct int `json:"loss_pct"`
	AvgRTT  int `json:"avg_rtt_ms"`
}

var (
	reLoss = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
	reRTT  = regexp.MustCompile(`=\s*[0-9.]+/([0-9.]+)/[0-9.]+`)
)

func PingProbeCtx(ctx context.Context, iface, targetIP string, count int) PingResult {
	res := PingResult{LossPct: 100, AvgRTT: 9999}
	if !ValidateIPv4(targetIP) {
		return res
	}
	if count < 1 {
		count = 3
	}
	if count > 20 {
		count = 20
	}
	args := []string{"-c", strconv.Itoa(count), "-W", "1", "-i", "0.2"}
	if iface != "" && ValidateInterface(iface) {
		args = append([]string{"-I", iface}, args...)
	}
	args = append(args, targetIP)

	out, _ := RunCmdCtx(ctx, time.Duration(count+4)*time.Second, "", "ping", args...)

	if m := reLoss.FindStringSubmatch(out); len(m) == 2 {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			res.LossPct = int(f + 0.5)
		}
	}
	if m := reRTT.FindStringSubmatch(out); len(m) == 2 {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			res.AvgRTT = int(f + 0.5)
		}
	}
	return res
}

func PingProbe(iface, targetIP string, count int) PingResult {
	return PingProbeCtx(context.Background(), iface, targetIP, count)
}

// DiscoverSafeMTUCtx respects ctx cancellation and exits fast if the host drops raw ICMP completely.
func DiscoverSafeMTUCtx(ctx context.Context, targetIP string) (pathMTU int, recMTU int) {
	if !ValidateIPv4(targetIP) {
		return 0, 1380
	}
	// Quick 1-packet reachability check so we don't burn 28s when WaterWall PingServer drops raw echo-requests
	if _, err := RunCmdCtx(ctx, 2*time.Second, "", "ping", "-c", "1", "-W", "1", targetIP); err != nil {
		return 0, 1380
	}
	sizes := []int{1472, 1452, 1420, 1392, 1360, 1320, 1280}
	for _, s := range sizes {
		if ctx.Err() != nil {
			return 0, 1380
		}
		_, err := RunCmdCtx(ctx, 3*time.Second, "", "ping", "-c", "2", "-W", "1", "-M", "do", "-s", strconv.Itoa(s), targetIP)
		if err == nil {
			pathMTU = s + 28
			rec := pathMTU - 60
			if rec > 1400 {
				rec = 1400
			}
			if rec < 1280 {
				rec = 1280
			}
			return pathMTU, rec
		}
	}
	return 0, 1380
}

func DiscoverSafeMTU(targetIP string) (pathMTU int, recMTU int) {
	return DiscoverSafeMTUCtx(context.Background(), targetIP)
}

func WaitForInterfaceCtx(ctx context.Context, dev string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if InterfaceExists(dev) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for interface %s", dev)
}

func WaitForInterface(dev string, timeout time.Duration) error {
	return WaitForInterfaceCtx(context.Background(), dev, timeout)
}

func WaitForInterfaceAddr(dev, svcName, extraLogFile string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if out, err := RunCmd(2*time.Second, "ip", "-4", "-o", "addr", "show", "dev", dev); err == nil && strings.Contains(out, "inet ") {
			return nil
		}
		if svcName != "" {
			st := ServiceStatus(svcName)
			if st == "failed" || st == "inactive" {
				diag := ReadServiceLogs(svcName, extraLogFile, 15)
				return fmt.Errorf("%s exited early (%s): %s", svcName, st, diag)
			}
		}
		time.Sleep(350 * time.Millisecond)
	}
	diag := ReadServiceLogs(svcName, extraLogFile, 12)
	return fmt.Errorf("timed out waiting for IPv4 address on %s. Recent logs: %s", dev, diag)
}

func WaitForInterfaceOrCrash(dev, svcName, extraLogFile string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if InterfaceExists(dev) {
			return nil
		}
		if svcName != "" {
			st := ServiceStatus(svcName)
			if st == "failed" || st == "inactive" {
				diag := ReadServiceLogs(svcName, extraLogFile, 15)
				return fmt.Errorf("%s exited early (%s): %s", svcName, st, diag)
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	diag := ReadServiceLogs(svcName, extraLogFile, 12)
	return fmt.Errorf("timed out waiting for interface %s. Recent logs: %s", dev, diag)
}

func ServiceStatus(svc string) string {
	out, err := RunCmd(3*time.Second, "systemctl", "is-active", svc)
	if err != nil && out == "" {
		return "inactive"
	}
	return out
}

func ReadServiceLogs(svc, extraFile string, lines int) string {
	if lines <= 0 || lines > 200 {
		lines = 40
	}
	var b strings.Builder
	if svc != "" {
		if out, err := RunCmd(5*time.Second, "journalctl", "-u", svc, "-n", strconv.Itoa(lines), "--no-pager"); err == nil && out != "" {
			b.WriteString(out)
		}
	}
	if extraFile != "" {
		// Read ONLY the last 64KB of extraFile via Seek so multi-hundred-MB logs can NEVER OOM-kill the panel!
		if f, err := os.Open(extraFile); err == nil {
			const maxTail = 64 << 10
			var seeked bool
			if info, sErr := f.Stat(); sErr == nil && info.Size() > maxTail {
				if _, skErr := f.Seek(-maxTail, io.SeekEnd); skErr == nil {
					seeked = true
				}
			}
			raw, rErr := io.ReadAll(io.LimitReader(f, maxTail))
			_ = f.Close()
			if rErr == nil && len(raw) > 0 {
				txt := strings.TrimSpace(string(raw))
				if seeked {
					if idx := strings.IndexByte(txt, '\n'); idx >= 0 {
						txt = txt[idx+1:]
					}
				}
				all := strings.Split(txt, "\n")
				if len(all) > lines {
					all = all[len(all)-lines:]
				}
				if b.Len() > 0 {
					b.WriteString("\n--- File Log ---\n")
				}
				b.WriteString(strings.Join(all, "\n"))
			}
		}
	}
	if b.Len() == 0 {
		return "(no logs available)"
	}
	return SanitizeSecrets(b.String())
}

func GetSystemStats() map[string]interface{} {
	load := "N/A"
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) >= 3 {
			load = fmt.Sprintf("%s %s %s", fields[0], fields[1], fields[2])
		}
	}
	memPct := 0
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail float64
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if fields[0] == "MemTotal:" {
				total, _ = strconv.ParseFloat(fields[1], 64)
			} else if fields[0] == "MemAvailable:" {
				avail, _ = strconv.ParseFloat(fields[1], 64)
			}
		}
		if total > 0 {
			memPct = int(((total - avail) / total) * 100)
		}
	}
	diskPct := 0
	var stfs syscall.Statfs_t
	if err := syscall.Statfs("/", &stfs); err == nil && stfs.Blocks > 0 {
		used := stfs.Blocks - stfs.Bavail
		diskPct = int((float64(used) / float64(stfs.Blocks)) * 100)
	}
	return map[string]interface{}{
		"load":     load,
		"mem_pct":  memPct,
		"disk_pct": diskPct,
		"qdisc":    DetectQdisc(),
	}
}
