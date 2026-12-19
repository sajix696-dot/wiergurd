package master

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/netops"
)

const MaxPeerLimitGB = 100000.0 // 100 TB cap prevents float64->uint64 overflow

func limitGBToBytes(gb float64) uint64 {
	if gb <= 0 || math.IsNaN(gb) || math.IsInf(gb, 0) {
		return 0
	}
	if gb > MaxPeerLimitGB {
		gb = MaxPeerLimitGB
	}
	return uint64(gb * 1024 * 1024 * 1024)
}

type Watchdog struct {
	store    *config.Store
	pool     *NodeClientPool
	deployMu *sync.Mutex
	quotaMu  *sync.Mutex
	syncMu   *sync.Mutex
	dataDir  string
	wwDir    string

	runCtx    context.Context
	stopMu    sync.Mutex
	stopping  bool
	pauseRefs        atomic.Int32
	quotaSyncPending atomic.Bool
	checkMu          sync.Mutex
	wakeCh           chan struct{}
	alertSem         chan struct{}
	wg               sync.WaitGroup

	mu               sync.Mutex
	consecFails      int
	consecDegraded   int
	consecOK         int
	alertedDown      bool
	alertedDegraded  bool
	restartCycles    int
	lastRestartCycle time.Time
	lastRestart      time.Time
	lastSvcRestart   time.Time
	lastWGRestart    time.Time
	lastQuotaFlush   time.Time
	tunnelState      string
	lastLoss         int
	lastRTT          int
	lastCheckedAt    int64
	alertStamps      map[string]time.Time

	nodeHealthGen atomic.Uint64
	nodeMu        sync.RWMutex
	nodeOnline    bool
	nodeHealth    map[string]interface{}
	nodeChecked   int64
}

func NewWatchdog(store *config.Store, pool *NodeClientPool, deployMu, quotaMu, syncMu *sync.Mutex, dataDir, wwDir string) *Watchdog {
	return &Watchdog{
		store:       store,
		pool:        pool,
		deployMu:    deployMu,
		quotaMu:     quotaMu,
		syncMu:      syncMu,
		dataDir:     dataDir,
		wwDir:       wwDir,
		runCtx:      context.Background(),
		wakeCh:      make(chan struct{}, 1),
		alertSem:    make(chan struct{}, 6),
		tunnelState: "IDLE",
		alertStamps: make(map[string]time.Time),
	}
}

func (w *Watchdog) Pause() {
	w.pauseRefs.Add(1)
	w.checkMu.Lock()
	w.checkMu.Unlock()
}

// Resume decrements pauseRefs atomically with CAS so a concurrent Pause() is NEVER overwritten to 0!
func (w *Watchdog) Resume() {
	for {
		cur := w.pauseRefs.Load()
		if cur <= 0 {
			return
		}
		if w.pauseRefs.CompareAndSwap(cur, cur-1) {
			if cur-1 == 0 {
				w.Wake()
			}
			return
		}
	}
}

func (w *Watchdog) isPaused() bool {
	return w.pauseRefs.Load() > 0
}

func (w *Watchdog) ResetState() {
	w.mu.Lock()
	w.consecFails = 0
	w.consecDegraded = 0
	w.consecOK = 0
	w.alertedDown = false
	w.alertedDegraded = false
	w.restartCycles = 0
	w.lastRestartCycle = time.Time{}
	w.lastRestart = time.Time{}
	w.lastSvcRestart = time.Time{}
	w.lastWGRestart = time.Time{}
	w.tunnelState = "IDLE"
	w.mu.Unlock()
}

func (w *Watchdog) Wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *Watchdog) Status() map[string]interface{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return map[string]interface{}{
		"state":           w.tunnelState,
		"last_loss":       w.lastLoss,
		"last_rtt":        w.lastRTT,
		"consec_fails":    w.consecFails,
		"last_checked_at": w.lastCheckedAt,
	}
}

func (w *Watchdog) CachedNodeHealth() (bool, map[string]interface{}) {
	w.nodeMu.RLock()
	defer w.nodeMu.RUnlock()
	if w.nodeHealth == nil {
		return w.nodeOnline, nil
	}
	cp := make(map[string]interface{}, len(w.nodeHealth))
	for k, v := range w.nodeHealth {
		cp[k] = v
	}
	return w.nodeOnline, cp
}

func (w *Watchdog) RefreshNodeHealthNow(ctx context.Context) {
	gen := w.nodeHealthGen.Add(1)
	st := w.store.Snapshot()
	nodeCfg, ok := st.FindNodeByID(st.ActiveNodeID)
	if !ok || !nodeCfg.Enabled {
		w.nodeMu.Lock()
		if w.nodeHealthGen.Load() == gen {
			w.nodeOnline = false
			w.nodeHealth = nil
			w.nodeChecked = time.Now().Unix()
		}
		w.nodeMu.Unlock()
		return
	}
	nc := w.pool.Get(nodeCfg)
	h, err := nc.Health(ctx)
	w.nodeMu.Lock()
	if w.nodeHealthGen.Load() == gen {
		w.nodeOnline = (err == nil)
		if err == nil {
			w.nodeHealth = h
		} else {
			w.nodeHealth = nil
		}
		w.nodeChecked = time.Now().Unix()
	}
	w.nodeMu.Unlock()
}

func (w *Watchdog) spawnLoop(name string, fn func()) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Watchdog] Panic recovered in %s: %v", name, r)
			}
		}()
		fn()
	}()
}

func (w *Watchdog) Start(ctx context.Context) {
	w.stopMu.Lock()
	w.runCtx = ctx
	w.stopping = false
	w.stopMu.Unlock()
	w.spawnLoop("nodeHealthLoop", func() { w.nodeHealthLoop(ctx) })
	w.spawnLoop("tunnelLoop", func() { w.tunnelLoop(ctx) })
	w.spawnLoop("peerQuotaLoop", func() { w.peerQuotaLoop(ctx) })
	w.spawnLoop("metricsFlushLoop", func() { w.metricsFlushLoop(ctx) })
}

func (w *Watchdog) Wait() {
	w.stopMu.Lock()
	w.stopping = true
	w.stopMu.Unlock()
	w.wg.Wait()
	_ = w.store.FlushDirtyState()
}

func (w *Watchdog) nodeHealthLoop(ctx context.Context) {
	w.RefreshNodeHealthNow(ctx)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.RefreshNodeHealthNow(ctx)
		}
	}
}

func (w *Watchdog) metricsFlushLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = w.store.FlushMetrics()
			return
		case <-ticker.C:
			if err := w.store.FlushMetrics(); err != nil {
				log.Printf("[Metrics] Failed flushing metrics.json: %v", err)
			}
		}
	}
}

func (w *Watchdog) tunnelLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	case <-w.wakeCh:
	}

	for {
		if !w.isPaused() {
			w.checkMu.Lock()
			if !w.isPaused() {
				st := w.store.Snapshot()
				if st.Tunnel.Deployed && st.Watchdog.Enabled {
					w.runTunnelCheck(ctx, st)
				} else {
					w.mu.Lock()
					w.tunnelState = "IDLE"
					w.mu.Unlock()
				}
			}
			w.checkMu.Unlock()
		}

		interval := w.store.Snapshot().Watchdog.IntervalSec
		if interval < 5 {
			interval = 15
		}
		timer := time.NewTimer(time.Duration(interval) * time.Second)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
		case <-w.wakeCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
}

func activeTunnelProbeTarget(tun config.TunnelConfig) (dev, targetIP, svc, innerSvc string) {
	if tun.Engine == "amneziawg" {
		dev = tun.TunDev
		if dev == "" {
			dev = "awg0"
		}
		return dev, tun.TunTrIP, "awg-quick@" + dev, ""
	}
	dev = tun.RouteDev
	if dev == "" {
		dev = tun.InnerWG.Dev
	}
	if dev == "" {
		dev = "wgtun0"
	}
	targetIP = tun.InnerWG.TunTrIP
	if targetIP == "" {
		targetIP = tun.TunTrIP
	}
	return dev, targetIP, "waterwall.service", "wg-quick@" + dev
}

func (w *Watchdog) syncWGShared(peersOnly bool) error {
	if w.syncMu != nil {
		w.syncMu.Lock()
		defer w.syncMu.Unlock()
	}
	fresh := w.store.Snapshot()
	if !fresh.Tunnel.Deployed {
		return nil
	}
	if peersOnly {
		return netops.SyncIranWireGuardPeersOnly(fresh.Tunnel, w.dataDir, fresh.Peers, fresh.SplitLock, fresh.GameSubnets)
	}
	return netops.SyncIranWireGuard(fresh.Tunnel, w.dataDir, fresh.Peers, fresh.SplitLock, fresh.GameSubnets)
}

// evaluateProbeSample implements the pure Watchdog state machine (fully unit-testable).
// Returns: (newState, action: ""|"restart"|"fallback", alertKey: ""|"TUN_DEGRADED"|"TUN_RECOVER", failCount)
func (w *Watchdog) evaluateProbeSample(res netops.PingResult, wd config.WatchdogConfig, now time.Time) (state, action, alertKey string, fails int) {
	lossWarn := wd.LossWarnPct
	if lossWarn < 1 {
		lossWarn = 10
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	w.lastLoss = res.LossPct
	w.lastRTT = res.AvgRTT
	w.lastCheckedAt = now.Unix()

	if res.LossPct >= wd.LossCritPct {
		w.consecFails++
		w.consecDegraded = 0
		w.consecOK = 0
		if w.consecFails >= wd.FailThreshold {
			w.tunnelState = "DOWN"
			w.alertedDown = true
			if now.Sub(w.lastRestart) >= time.Duration(wd.RestartCooldown)*time.Second {
				w.lastRestart = now
				fails = w.consecFails
				w.consecFails = 0
				cycleWindow := 10 * time.Minute
				if dynWin := time.Duration(wd.RestartCooldown*3) * time.Second; dynWin > cycleWindow {
					cycleWindow = dynWin
				}
				if !w.lastRestartCycle.IsZero() && now.Sub(w.lastRestartCycle) > cycleWindow {
					w.restartCycles = 0
				}
				w.restartCycles++
				w.lastRestartCycle = now
				if wd.AutoFallback && w.restartCycles >= 2 {
					return "DOWN", "fallback", "", fails
				}
				return "DOWN", "restart", "", fails
			}
			return "DOWN", "", "", 0
		}
		w.tunnelState = "DEGRADED"
		return "DEGRADED", "", "", 0
	}

	if res.LossPct >= lossWarn || res.AvgRTT >= wd.RTTWarnMs {
		w.consecFails = 0
		w.consecOK = 0
		w.consecDegraded++
		w.tunnelState = "DEGRADED"
		if w.consecDegraded >= 2 && !w.alertedDegraded {
			w.alertedDegraded = true
			return "DEGRADED", "", "TUN_DEGRADED", 0
		}
		return "DEGRADED", "", "", 0
	}

	// Healthy sample
	w.consecFails = 0
	w.consecDegraded = 0
	w.consecOK++
	w.tunnelState = "OK"
	if w.consecOK >= 2 {
		w.restartCycles = 0
		if w.alertedDown || w.alertedDegraded {
			w.alertedDown = false
			w.alertedDegraded = false
			return "OK", "", "TUN_RECOVER", 0
		}
	}
	return "OK", "", "", 0
}

func (w *Watchdog) runTunnelCheck(ctx context.Context, st config.State) {
	tun := st.Tunnel
	routeDev, targetIP, svc, innerSvc := activeTunnelProbeTarget(tun)
	now := time.Now()
	wd := st.Watchdog

	isSvcHealthy := func(name string) bool {
		s := netops.ServiceStatus(name)
		return s == "active" || s == "activating"
	}

	// 1. Check player WireGuard (wg0) health
	wgSvc := "wg-quick@" + tun.WGDev
	if tun.WGDev != "" && !isSvcHealthy(wgSvc) {
		w.mu.Lock()
		canWG := now.Sub(w.lastWGRestart) >= time.Duration(wd.RestartCooldown)*time.Second
		if canWG {
			w.lastWGRestart = now
		}
		w.mu.Unlock()
		if canWG {
			log.Printf("[Watchdog] Player WireGuard service %s is down; recovering...", wgSvc)
			if err := w.syncWGShared(false); err != nil {
				w.SendAlertAsync("WG0_DOWN", fmt.Sprintf("🚨 <b>Players WireGuard (%s) Down!</b>\nRecovery failed: <code>%s</code>", html.EscapeString(wgSvc), html.EscapeString(netops.TruncateUTF8(err.Error(), 300))), 120)
			} else {
				w.SendAlertAsync("WG0_DOWN", fmt.Sprintf("⚠️ <b>Players WireGuard (%s) Recovered</b>\nService was inactive and has been restarted.", html.EscapeString(wgSvc)), 120)
			}
		}
	}

	// 2. Check outer/inner tunnel systemd services
	needSvcRestart := !isSvcHealthy(svc) || (innerSvc != "" && !isSvcHealthy(innerSvc))
	if needSvcRestart {
		w.mu.Lock()
		canRestart := now.Sub(w.lastSvcRestart) >= time.Duration(wd.RestartCooldown)*time.Second
		if canRestart {
			w.lastSvcRestart = now
		}
		w.mu.Unlock()
		if canRestart {
			log.Printf("[Watchdog] Tunnel service inactive (%s / %s); restarting...", svc, innerSvc)
			okLocal, _ := w.restartTunnelBothSides(ctx, st, false)
			if okLocal {
				w.SendAlertAsync("SVC_DOWN", fmt.Sprintf("🚨 <b>Tunnel Service Restarted</b>\n<code>%s</code> was down and has been recovered.", html.EscapeString(svc)), 120)
			} else {
				w.SendAlertAsync("SVC_DOWN", fmt.Sprintf("🔥 <b>Tunnel Service Recovery FAILED</b>\n<code>%s</code> is down and automatic restart failed!", html.EscapeString(svc)), 120)
			}
		}
	}

	// 3. Non-disruptive PBR + rp_filter + iptables + ipset integrity check under syncMu with fresh Snapshot
	//    (prevents overwriting concurrent admin SplitLock/ipset edits!)
	if w.syncMu == nil || w.syncMu.TryLock() {
		freshSt := w.store.Snapshot()
		if freshSt.Tunnel.Deployed {
			fRouteDev, fTargetIP, _, _ := activeTunnelProbeTarget(freshSt.Tunnel)
			healed, err := netops.CheckAndHealRouting("iran", fRouteDev, freshSt.Tunnel.TunDev, fTargetIP, freshSt.Tunnel.WGDev, freshSt.Tunnel.WGSubnet, freshSt.Tunnel.IranWAN, freshSt.Tunnel.WGPort, freshSt.SplitLock, freshSt.GameSubnets)
			if healed && err == nil {
				w.SendAlertAsync("PBR_HEAL", "⚠️ <b>Routing / Firewall Auto-Repaired</b>\nTable 200 PBR, rp_filter, FORWARD, or ipset rules were restored.", 120)
			}
		}
		if w.syncMu != nil {
			w.syncMu.Unlock()
		}
	}

	// 4. Ping inside encrypted tunnel
	res := netops.PingProbeCtx(ctx, routeDev, targetIP, 5)
	if ctx.Err() != nil {
		return
	}
	now = time.Now()

	curState, action, alertKey, fails := w.evaluateProbeSample(res, wd, now)

	switch action {
	case "fallback":
		switched, attempted, targetEngine := w.tryAutoFallback(ctx)
		if switched {
			w.mu.Lock()
			w.restartCycles = 0
			w.mu.Unlock()
			w.SendAlertAsync("AUTO_FALLBACK", fmt.Sprintf("🔁 <b>Auto-Fallback Activated</b>\nPrimary engine failed repeatedly (Loss %d%%). Switched &amp; verified both servers on <code>%s</code>.", res.LossPct, html.EscapeString(targetEngine)), 180)
			w.store.AppendMetric(config.MetricPoint{Timestamp: now.Unix(), LossPct: res.LossPct, AvgRTTMs: res.AvgRTT, State: curState})
			return
		}
		if attempted {
			// Rollback ALREADY restarted both servers on the primary engine; do NOT double-restart!
			w.SendAlertAsync("TUN_DOWN", fmt.Sprintf("🚨 <b>Auto-Fallback Failed &amp; Rolled Back</b>\nLoss: <b>%d%%</b> (%d fails). Reverted both servers to primary engine.", res.LossPct, fails), 180)
			w.store.AppendMetric(config.MetricPoint{Timestamp: now.Unix(), LossPct: res.LossPct, AvgRTTMs: res.AvgRTT, State: curState})
			return
		}
		// Fallback skipped (alternative engine not installed) -> fall through to standard two-sided restart
		fallthrough
	case "restart":
		log.Printf("[Watchdog] Tunnel frozen (loss=%d%%, fails=%d). Restarting both sides...", res.LossPct, fails)
		okLocal, okNode := w.restartTunnelBothSides(ctx, w.store.Snapshot(), true)
		statusMsg := "Restarted tunnel on both Iran &amp; Exit Node."
		if !okLocal {
			statusMsg = "Local Iran restart FAILED (check logs)."
		} else if !okNode {
			statusMsg = "Iran restarted, but Exit Node restart was UNREACHABLE."
		}
		w.SendAlertAsync("TUN_DOWN", fmt.Sprintf("🚨 <b>Tunnel Down / Frozen</b>\nLoss: <b>%d%%</b> (%d fails)\nAction: %s", res.LossPct, fails, statusMsg), 180)
	}

	if alertKey == "TUN_DEGRADED" {
		w.SendAlertAsync("TUN_DEGRADED", fmt.Sprintf("⚠️ <b>Tunnel Degraded</b>\nLoss: <b>%d%%</b> | Avg Ping: <b>%dms</b>", res.LossPct, res.AvgRTT), 300)
	} else if alertKey == "TUN_RECOVER" {
		w.SendAlertAsync("TUN_RECOVER", fmt.Sprintf("✅ <b>Tunnel Recovered</b>\nLoss: <b>%d%%</b> | Avg Ping: <b>%dms</b>", res.LossPct, res.AvgRTT), 60)
	}

	w.store.AppendMetric(config.MetricPoint{
		Timestamp: now.Unix(),
		LossPct:   res.LossPct,
		AvgRTTMs:  res.AvgRTT,
		State:     curState,
	})
}

func (w *Watchdog) restartTunnelBothSides(ctx context.Context, st config.State, restartNode bool) (localOK bool, nodeOK bool) {
	if !w.deployMu.TryLock() {
		return false, false
	}
	defer w.deployMu.Unlock()

	nodeOK = true
	depNode, hasNode := st.DeployedNode()
	if restartNode && hasNode && depNode.Enabled {
		if err := w.pool.Get(depNode).Restart(ctx); err != nil {
			log.Printf("[Watchdog] Exit node restart failed: %v", err)
			nodeOK = false
		}
	}

	tun := st.Tunnel
	wanIF := tun.IranWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = tun.IranWANIP
	}
	ipChanged := localSrcIP != "" && localSrcIP != tun.IranWANIP

	var err error
	if tun.Engine == "amneziawg" {
		peerIP := tun.DeployedNodeIP
		if peerIP == "" && hasNode {
			peerIP = depNode.IP
		}
		err = netops.DeployAmneziaWG(w.dataDir, "iran", tun, peerIP, wanIF)
	} else if !ipChanged {
		err = netops.QuickRestartWaterWall(w.wwDir, "iran", tun, wanIF)
		if err != nil {
			peerIP := tun.DeployedNodeIP
			if peerIP == "" && hasNode {
				peerIP = depNode.IP
			}
			err = netops.DeployWaterWall(w.wwDir, w.dataDir, "iran", tun, localSrcIP, peerIP, wanIF)
		}
	} else {
		peerIP := tun.DeployedNodeIP
		if peerIP == "" && hasNode {
			peerIP = depNode.IP
		}
		err = netops.DeployWaterWall(w.wwDir, w.dataDir, "iran", tun, localSrcIP, peerIP, wanIF)
	}
	if err != nil {
		log.Printf("[Watchdog] Local tunnel recovery error: %v", err)
		return false, nodeOK
	}
	if ipChanged || wanIF != tun.IranWAN {
		_ = w.store.Update(func(s *config.State) error {
			s.Tunnel.IranWAN = wanIF
			s.Tunnel.IranWANIP = localSrcIP
			return nil
		})
	}
	routeDev, targetIP, _, _ := activeTunnelProbeTarget(tun)
	_ = netops.ApplyTunnelRouting("iran", routeDev, tun.TunDev, targetIP, tun.WGSubnet, wanIF)
	// Take fresh snapshot under syncMu so concurrent SplitLock/ipset edits are never clobbered
	if w.syncMu != nil {
		w.syncMu.Lock()
	}
	fresh := w.store.Snapshot()
	netops.ApplyWGForwardingRules(fresh.Tunnel.WGDev, routeDev, fresh.Tunnel.WGPort, fresh.SplitLock, fresh.GameSubnets)
	if w.syncMu != nil {
		w.syncMu.Unlock()
	}
	return true, nodeOK
}

func (w *Watchdog) tryAutoFallback(ctx context.Context) (switched bool, attempted bool, targetEngine string) {
	if !w.deployMu.TryLock() {
		return false, false, ""
	}
	defer w.deployMu.Unlock()

	st := w.store.Snapshot()
	depNode, ok := st.DeployedNode()
	if !ok || !depNode.Enabled {
		return false, false, ""
	}
	prevTun := st.Tunnel
	nextEngine := "amneziawg"
	if prevTun.Engine == "amneziawg" {
		nextEngine = "waterwall-ping"
	}

	tun := prevTun
	tun.Engine = nextEngine
	if nextEngine == "amneziawg" {
		if err := netops.CheckAmneziaInstalled(); err != nil {
			log.Printf("[Watchdog] Auto-fallback skipped (AmneziaWG unavailable locally): %v", err)
			return false, false, ""
		}
		awgPort := tun.AWG.Port
		if !netops.ValidatePort(awgPort) || awgPort == tun.WGPort || awgPort == depNode.Port {
			awgPort = 41523
			if awgPort == tun.WGPort || awgPort == depNode.Port {
				awgPort = 41524
			}
		}
		awgParams, err := netops.GenerateAmneziaParams(awgPort)
		if err != nil {
			return false, false, ""
		}
		tun.TunDev = "awg0"
		tun.RouteDev = "awg0"
		tun.AWG = awgParams
	} else {
		if err := netops.CheckWaterWallInstalled(w.wwDir); err != nil {
			log.Printf("[Watchdog] Auto-fallback skipped (WaterWall unavailable locally): %v", err)
			return false, false, ""
		}
		innerPort := tun.InnerWG.Port
		if !netops.ValidatePort(innerPort) || innerPort == tun.WGPort {
			innerPort = 51821
			if innerPort == tun.WGPort {
				innerPort = 51822
			}
		}
		iwg, err := netops.GenerateInnerWGParams(innerPort, tun.TunMTU)
		if err != nil {
			return false, false, ""
		}
		tun.TunDev = "ww0"
		tun.RouteDev = iwg.Dev
		tun.InnerWG = iwg
	}

	wanIF := tun.IranWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
		tun.IranWAN = wanIF
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = tun.IranWANIP
	}
	tun.IranWANIP = localSrcIP

	tun.Deployed = true
	tun.DeployedNodeID = depNode.ID
	tun.DeployedNodeIP = depNode.IP
	tun.DeployedAt = time.Now().Unix()

	nc := w.pool.Get(depNode)
	if _, err := nc.Deploy(ctx, nextEngine, tun, depNode.IP); err != nil {
		log.Printf("[Watchdog] Auto-fallback node deploy failed: %v", err)
		return false, false, ""
	}

	iranSaveTun := tun
	iranSaveTun.AWG.TurkeyPriv = ""
	iranSaveTun.InnerWG.TurkeyPriv = ""
	if err := w.store.Update(func(s *config.State) error {
		s.Tunnel = iranSaveTun
		return nil
	}); err != nil {
		log.Printf("[Watchdog] Auto-fallback state save failed: %v", err)
		rbCtx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		_ = nc.Rollback(rbCtx)
		cancel()
		return false, true, ""
	}

	oldPorts := []int{prevTun.InnerWG.Port, prevTun.AWG.Port}
	netops.StopWaterWall(prevTun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(prevTun)
	netops.CleanupEngineRules("iran", prevTun.WGDev, prevTun.WGSubnet, prevTun.IranWAN, prevTun.DeployedNodeIP, oldPorts, prevTun.TunDev, prevTun.RouteDev, prevTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	var irErr error
	if nextEngine == "amneziawg" {
		irErr = netops.DeployAmneziaWG(w.dataDir, "iran", iranSaveTun, depNode.IP, wanIF)
	} else {
		irErr = netops.DeployWaterWall(w.wwDir, w.dataDir, "iran", iranSaveTun, localSrcIP, depNode.IP, wanIF)
	}

	verifiedOK := false
	if irErr == nil {
		time.Sleep(1500 * time.Millisecond)
		rDev, tIP, _, _ := activeTunnelProbeTarget(iranSaveTun)
		vp := netops.PingProbeCtx(ctx, rDev, tIP, 4)
		verifiedOK = vp.LossPct < 80
	}

	if irErr != nil || !verifiedOK {
		if ctx.Err() != nil {
			// Restore wg0 forwarding rules before exiting on SIGTERM so players aren't left blackholed
			if irErr == nil {
				_ = w.syncWGShared(false)
			}
			return false, true, ""
		}
		log.Printf("[Watchdog] Auto-fallback %s failed verification (err=%v, verified=%v); rolling back...", nextEngine, irErr, verifiedOK)
		failPorts := []int{iranSaveTun.InnerWG.Port, iranSaveTun.AWG.Port}
		netops.StopWaterWall(iranSaveTun.InnerWG.Dev)
		netops.StopAmneziaWGForTunnel(iranSaveTun)
		netops.CleanupEngineRules("iran", iranSaveTun.WGDev, iranSaveTun.WGSubnet, wanIF, depNode.IP, failPorts, iranSaveTun.TunDev, iranSaveTun.RouteDev, iranSaveTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

		_ = w.store.Update(func(s *config.State) error {
			s.Tunnel = prevTun
			return nil
		})
		rbCtx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		_ = nc.Rollback(rbCtx)
		cancel()
		if prevTun.Engine == "amneziawg" {
			_ = netops.DeployAmneziaWG(w.dataDir, "iran", prevTun, depNode.IP, wanIF)
		} else {
			_ = netops.DeployWaterWall(w.wwDir, w.dataDir, "iran", prevTun, localSrcIP, depNode.IP, wanIF)
		}
		_ = w.syncWGShared(false)
		return false, true, ""
	}

	if err := w.syncWGShared(false); err != nil {
		log.Printf("[Watchdog] Auto-fallback wg0 sync warning: %v", err)
	}
	return true, true, nextEngine
}

func (w *Watchdog) peerQuotaLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Final flush to disk ONLY (skipKernelSync=true so SIGTERM never triggers systemctl)
			w.runQuotaTick(true, true)
			return
		case <-ticker.C:
			w.mu.Lock()
			forceFlush := time.Since(w.lastQuotaFlush) >= 5*time.Minute
			w.mu.Unlock()
			w.runQuotaTick(forceFlush, false)
		}
	}
}

func (w *Watchdog) runQuotaTick(forceFlush, skipKernelSync bool) {
	w.quotaMu.Lock()
	defer w.quotaMu.Unlock()

	st := w.store.Snapshot()
	if len(st.Peers) == 0 {
		return
	}
	var dump map[string]netops.WGPeerDump
	if st.Tunnel.Deployed {
		dump = netops.ReadWGDump(st.Tunnel.WGDev)
	}
	now := time.Now().Unix()

	// RTC Clock-Jump Mass-Expiry Protection:
	// If clock jumped forward > 24h since last quota tick AND NTP is NOT synchronized, skip expiry cuts!
	allowExpiry := true
	if st.LastQuotaTime > 0 && (now-st.LastQuotaTime) > 86400 && !netops.IsTimeSynced() {
		allowExpiry = false
		log.Printf("[Quota] WARNING: clock jumped forward >24h without NTP sync (prev=%d now=%d); skipping peer expirations until NTP syncs", st.LastQuotaTime, now)
	}

	needSync := false
	flushed := false

	saveErr := w.store.UpdateQuotaBatched(forceFlush, func(s *config.State) (bool, bool) {
		changed := false
		urgent := false
		if allowExpiry && (s.LastQuotaTime == 0 || (now-s.LastQuotaTime) >= 300) {
			s.LastQuotaTime = now
			changed = true
		}
		for i := range s.Peers {
			p := &s.Peers[i]
			if !p.Enabled {
				continue
			}
			if d, ok := dump[p.PublicKey]; ok {
				var dRX, dTX uint64
				if d.RXBytes >= p.LastKernelRX {
					dRX = d.RXBytes - p.LastKernelRX
				} else {
					dRX = d.RXBytes
				}
				if d.TXBytes >= p.LastKernelTX {
					dTX = d.TXBytes - p.LastKernelTX
				} else {
					dTX = d.TXBytes
				}
				if dRX > 0 || dTX > 0 || d.RXBytes != p.LastKernelRX || d.TXBytes != p.LastKernelTX {
					p.TotalRX += dRX
					p.TotalTX += dTX
					p.LastKernelRX = d.RXBytes
					p.LastKernelTX = d.TXBytes
					changed = true
				}
				if d.LatestHandshake > p.LastHandshake {
					p.LastHandshake = d.LatestHandshake
					changed = true
				}
			}

			// During shutdown (skipKernelSync=true), only persist traffic deltas;
			// defer peer disabling until next boot so wg0 never stays out of sync with state.json!
			if skipKernelSync {
				continue
			}
			if allowExpiry && p.ExpiresAt > 0 && now >= p.ExpiresAt {
				p.Enabled = false
				p.DisabledReason = "expired"
				p.DisabledAt = now
				p.LastKernelRX = 0
				p.LastKernelTX = 0
				needSync = true
				changed = true
				urgent = true
				log.Printf("[Quota] Peer %s (%s) auto-disabled: expired", p.Name, p.IP)
			} else if p.LimitGB > 0 {
				limitBytes := limitGBToBytes(p.LimitGB)
				if limitBytes > 0 && p.TotalRX+p.TotalTX >= limitBytes {
					p.Enabled = false
					p.DisabledReason = "quota_exceeded"
					p.DisabledAt = now
					p.LastKernelRX = 0
					p.LastKernelTX = 0
					needSync = true
					changed = true
					urgent = true
					log.Printf("[Quota] Peer %s (%s) auto-disabled: quota_exceeded (%.2f GB)", p.Name, p.IP, p.LimitGB)
				}
			}
		}
		if forceFlush || urgent {
			flushed = true
		}
		return changed, urgent
	})
	if saveErr != nil {
		log.Printf("[Quota] Failed saving state: %v", saveErr)
	} else if flushed {
		w.mu.Lock()
		w.lastQuotaFlush = time.Now()
		w.mu.Unlock()
	}

	if (needSync || w.quotaSyncPending.Load()) && !skipKernelSync && st.Tunnel.Deployed {
		if err := w.syncWGShared(true); err != nil {
			w.quotaSyncPending.Store(true)
			log.Printf("[Quota] Failed syncing wg0 after disabling peer (will retry next tick): %v", err)
		} else {
			w.quotaSyncPending.Store(false)
		}
	}
}

func (w *Watchdog) SendAlertAsync(eventKey, htmlMessage string, cooldownSec int) {
	select {
	case w.alertSem <- struct{}{}:
		w.stopMu.Lock()
		if w.stopping {
			w.stopMu.Unlock()
			<-w.alertSem
			return
		}
		ctx := w.runCtx
		w.wg.Add(1)
		w.stopMu.Unlock()
		go func() {
			defer w.wg.Done()
			defer func() { <-w.alertSem }()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[Telegram] Panic recovered: %v", r)
				}
			}()
			if ctx == nil {
				ctx = context.Background()
			}
			if err := w.sendAlertInternal(ctx, eventKey, htmlMessage, cooldownSec, false); err != nil {
				log.Printf("[Telegram] Alert (%s) delivery failed: %s", eventKey, netops.SanitizeSecrets(err.Error()))
			}
		}()
	default:
	}
}

func (w *Watchdog) SendTestAlert(ctx context.Context, htmlMessage string) error {
	return w.sendAlertInternal(ctx, "TEST", htmlMessage, 0, true)
}

func (w *Watchdog) sendAlertInternal(ctx context.Context, eventKey, htmlMessage string, cooldownSec int, strictErr bool) error {
	st := w.store.Snapshot()
	wd := st.Watchdog
	if !wd.TGEnabled {
		if strictErr {
			return fmt.Errorf("هشدار تلگرام غیرفعال است؛ ابتدا تیک فعال‌سازی را بزنید و ذخیره کنید")
		}
		return nil
	}
	if !netops.ValidateBotToken(wd.TGBotToken) || !netops.ValidateChatID(wd.TGChatID) {
		if strictErr {
			return fmt.Errorf("فرمت Bot Token یا Chat ID معتبر نیست")
		}
		return nil
	}

	if cooldownSec > 0 {
		w.mu.Lock()
		if last, ok := w.alertStamps[eventKey]; ok && time.Since(last) < time.Duration(cooldownSec)*time.Second {
			w.mu.Unlock()
			return nil
		}
		w.mu.Unlock()
	}

	label := netops.SanitizeSingleLine(wd.ServerLabel, 48)
	if label == "" {
		label = "ww-game"
	}
	// Truncate raw message by UTF-8 runes BEFORE wrapping HTML header/footer so tags never break!
	safeBody := netops.TruncateUTF8(htmlMessage, 3600)
	text := fmt.Sprintf("<b>[ww-game | %s]</b>\n%s\n<i>Time: %s</i>",
		html.EscapeString(label), safeBody, time.Now().Format("2006-01-02 15:04:05"))

	var err error
	triedNode := false
	depNode, hasNode := st.DeployedNode()
	if wd.TGViaNode {
		relayCtx, relayCancel := context.WithTimeout(ctx, 14*time.Second)
		if hasNode && depNode.Enabled {
			triedNode = true
			err = w.pool.Get(depNode).SendTelegramRelay(relayCtx, wd.TGBotToken, wd.TGChatID, text)
		}
		// Bounded failover (max 3 alternate nodes within 14s total) so alertSem never saturates during WAN outage
		if (!triedNode || err != nil) && relayCtx.Err() == nil {
			altTried := 0
			for _, alt := range st.Nodes {
				if altTried >= 3 || relayCtx.Err() != nil {
					break
				}
				if !alt.Enabled || (hasNode && alt.ID == depNode.ID) {
					continue
				}
				altTried++
				triedNode = true
				if altErr := w.pool.Get(alt).SendTelegramRelay(relayCtx, wd.TGBotToken, wd.TGChatID, text); altErr == nil {
					err = nil
					break
				} else if err == nil {
					err = altErr
				}
			}
		}
		relayCancel()
		if !triedNode && strictErr && strings.TrimRight(wd.TGAPIBase, "/") == "https://api.telegram.org" {
			return fmt.Errorf("گزینه «ارسال از طریق نود خارج» فعال است ولی هنوز نود خارجی متصل نشده است")
		}
	}

	if (!triedNode) || (err != nil && strings.TrimRight(wd.TGAPIBase, "/") != "https://api.telegram.org") {
		base, bErr := netops.ValidateTelegramBaseURL(wd.TGAPIBase)
		if bErr != nil {
			return bErr
		}
		apiURL := fmt.Sprintf("%s/bot%s/sendMessage", base, strings.TrimSpace(wd.TGBotToken))
		form := url.Values{}
		form.Set("chat_id", strings.TrimSpace(wd.TGChatID))
		form.Set("text", text)
		form.Set("parse_mode", "HTML")
		form.Set("disable_web_page_preview", "true")
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(form.Encode()))
		if rErr != nil {
			return errors.New(netops.SanitizeSecrets(rErr.Error()))
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, postErr := netops.SafeHTTPClient().Do(req)
		if postErr != nil {
			return errors.New(netops.SanitizeSecrets(postErr.Error()))
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 300 {
			return fmt.Errorf("telegram returned HTTP %d", resp.StatusCode)
		}
		err = nil
	}
	if err == nil && cooldownSec > 0 {
		w.mu.Lock()
		w.alertStamps[eventKey] = time.Now()
		w.mu.Unlock()
	}
	return err
}
