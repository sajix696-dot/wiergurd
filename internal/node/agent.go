package node

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/netops"
	"ww-game-panel/internal/pairing"
)

type DeployRequest struct {
	Engine   string              `json:"engine"`
	Tunnel   config.TunnelConfig `json:"tunnel"`
	TurkeyIP string              `json:"turkey_ip"`
}

type ProbeRequest struct {
	TargetIP string `json:"target_ip"`
}

type TelegramRelayRequest struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
	Text     string `json:"text"`
}

type authAttempt struct {
	Fails     int
	WindowEnd time.Time
}

type Agent struct {
	store    *config.Store
	version  string
	dataDir  string
	wwDir    string
	deployMu sync.Mutex
	probeSem chan struct{}
	tgSem    chan struct{}
	wg       sync.WaitGroup

	rateMu   sync.Mutex
	authRate map[string]authAttempt
}

func NewAgent(store *config.Store, version, dataDir, wwDir string) *Agent {
	return &Agent{
		store:    store,
		version:  version,
		dataDir:  dataDir,
		wwDir:    wwDir,
		probeSem: make(chan struct{}, 1),
		tgSem:    make(chan struct{}, 4),
		authRate: make(map[string]authAttempt),
	}
}

func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/health", a.auth(a.handleHealth))
	mux.HandleFunc("/agent/probe", a.auth(a.handleProbe))
	mux.HandleFunc("/agent/deploy", a.auth(a.handleDeploy))
	mux.HandleFunc("/agent/rollback", a.auth(a.handleRollback))
	mux.HandleFunc("/agent/restart", a.auth(a.handleRestart))
	mux.HandleFunc("/agent/stop", a.auth(a.handleStop))
	mux.HandleFunc("/agent/rotate-secret", a.auth(a.handleRotateSecret))
	mux.HandleFunc("/agent/telegram", a.auth(a.handleTelegramRelay))
	mux.HandleFunc("/agent/logs", a.auth(a.handleLogs))
	return mux
}

func (a *Agent) Start(ctx context.Context, port int, publicIP string) error {
	stPrev := a.store.Snapshot()
	if publicIP == "" {
		publicIP = netops.DetectPublicIP()
	}
	if publicIP == "" && netops.ValidateIPv4(stPrev.NodePublicIP) {
		publicIP = stPrev.NodePublicIP
	}
	wanIF := netops.DetectWANInterface()
	wanLocalIP := netops.DetectWANLocalIP(wanIF)

	certPath := filepath.Join(a.dataDir, "node.crt")
	keyPath := filepath.Join(a.dataDir, "node.key")
	// Preserve pinned Node TLS fingerprint across transient IP/DHCP changes (requireHostIP=false, 10y validity)
	fp, err := pairing.EnsureTLSCertWithOpts(certPath, keyPath, publicIP, "localhost", false, 3650)
	if err != nil {
		return fmt.Errorf("TLS cert generation failed: %w", err)
	}

	if err := a.store.Update(func(st *config.State) error {
		st.Mode = "node"
		st.NodePort = port
		if publicIP != "" {
			st.NodePublicIP = publicIP
		}
		if wanIF != "" {
			st.NodeWAN = wanIF
		}
		if netops.ValidateIPv4(wanLocalIP) {
			st.NodeWANIP = wanLocalIP
		}
		st.NodeCertFP = fp
		return nil
	}); err != nil {
		log.Printf("[Node] WARNING: failed updating state.json on boot (disk full?): %v", err)
	}

	st := a.store.Snapshot()
	if st.Tunnel.Deployed {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[Node] Panic recovered in recoverOnBoot: %v", r)
				}
			}()
			a.recoverOnBoot(ctx, st)
		}()
	}

	log.Printf("[Node] Agent %s listening on https://0.0.0.0:%d (public=%s, wan=%s, local_ip=%s)", a.version, port, st.NodePublicIP, st.NodeWAN, st.NodeWANIP)
	log.Printf("[Node] Run 'ww-game-panel --mode node --print-token' locally via SSH to view the pairing token.")

	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Node] Panic recovered in routeHealerLoop: %v", r)
			}
		}()
		a.routeHealerLoop(ctx)
	}()

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           a.Handler(),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      125 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
		},
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	err = srv.ListenAndServeTLS(certPath, keyPath)
	<-shutdownDone
	a.wg.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (a *Agent) recoverOnBoot(ctx context.Context, st config.State) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Second):
	}
	if !a.deployMu.TryLock() {
		return
	}
	defer a.deployMu.Unlock()

	wan := st.NodeWAN
	if wan == "" || !netops.InterfaceExists(wan) {
		wan = netops.DetectWANInterface()
	}
	_, _ = netops.ApplyGamingSysctl()
	routeDev, tunTrIP := activeRouteInfo(st.Tunnel)
	if st.Tunnel.Engine == "waterwall-ping" {
		netops.ApplyICMPDropRule(st.Tunnel.IranIP)
		if netops.ValidatePort(st.Tunnel.InnerWG.Port) {
			_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-i", st.Tunnel.TunDev, "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.InnerWG.Port), "-j", "ACCEPT")
		}
	} else if st.Tunnel.Engine == "amneziawg" && netops.ValidatePort(st.Tunnel.AWG.Port) {
		if netops.ValidateIPv4(st.Tunnel.IranIP) {
			_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-s", st.Tunnel.IranIP, "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.AWG.Port), "-j", "ACCEPT")
		} else {
			_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.AWG.Port), "-j", "ACCEPT")
		}
	}
	_ = netops.WaitForInterface(routeDev, 10*time.Second)
	if err := netops.ApplyTunnelRouting("turkey", routeDev, st.Tunnel.TunDev, tunTrIP, st.Tunnel.WGSubnet, wan); err != nil {
		log.Printf("[Node] Boot routing recovery warning: %v", err)
	}
}

func activeRouteInfo(tun config.TunnelConfig) (routeDev, tunTrIP string) {
	if tun.Engine == "amneziawg" {
		dev := tun.TunDev
		if dev == "" {
			dev = "awg0"
		}
		return dev, tun.TunTrIP
	}
	dev := tun.RouteDev
	if dev == "" {
		dev = tun.InnerWG.Dev
	}
	if dev == "" {
		dev = "wgtun0"
	}
	trIP := tun.InnerWG.TunTrIP
	if trIP == "" {
		trIP = tun.TunTrIP
	}
	return dev, trIP
}

// routeHealerLoop includes a 15s boot grace period and 90s service-restart cooldown to prevent restart storms.
func (a *Agent) routeHealerLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}

	var lastSvcRestart time.Time
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Periodic GC of expired authRate entries
			nowGC := time.Now()
			a.rateMu.Lock()
			for k, v := range a.authRate {
				if nowGC.After(v.WindowEnd) {
					delete(a.authRate, k)
				}
			}
			a.rateMu.Unlock()

			if !a.deployMu.TryLock() {
				continue
			}
			st := a.store.Snapshot()
			if st.Tunnel.Deployed {
				wan := st.NodeWAN
				if wan == "" || !netops.InterfaceExists(wan) {
					wan = netops.DetectWANInterface()
				}
				routeDev, tunTrIP := activeRouteInfo(st.Tunnel)
				canRestart := time.Since(lastSvcRestart) >= 90*time.Second
				isSvcUp := func(name string) bool {
					s := netops.ServiceStatus(name)
					return s == "active" || s == "activating"
				}
				if st.Tunnel.Engine == "amneziawg" {
					svc := "awg-quick@" + routeDev
					if !isSvcUp(svc) && canRestart {
						lastSvcRestart = time.Now()
						log.Printf("[Node] %s inactive; restarting...", svc)
						if out, rErr := netops.RunCmd(15*time.Second, "systemctl", "restart", svc); rErr != nil {
							log.Printf("[Node] %s restart failed: %s (%v)", svc, out, rErr)
						}
					}
					if netops.ValidatePort(st.Tunnel.AWG.Port) && netops.ValidateIPv4(st.Tunnel.IranIP) {
						_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-s", st.Tunnel.IranIP, "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.AWG.Port), "-j", "ACCEPT")
					}
				} else {
					innerSvc := "wg-quick@" + routeDev
					if (!isSvcUp("waterwall.service") || !isSvcUp(innerSvc)) && canRestart {
						lastSvcRestart = time.Now()
						log.Printf("[Node] WaterWall or %s inactive; recovering...", innerSvc)
						if qErr := netops.QuickRestartWaterWall(a.wwDir, "turkey", st.Tunnel, wan); qErr != nil {
							log.Printf("[Node] QuickRestartWaterWall failed (%v); falling back to full DeployWaterWall...", qErr)
							localSrcIP := netops.DetectWANLocalIP(wan)
							if !netops.ValidateIPv4(localSrcIP) {
								localSrcIP = st.NodeWANIP
							}
							if dErr := netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", st.Tunnel, localSrcIP, st.Tunnel.IranIP, wan); dErr != nil {
								log.Printf("[Node] Fallback DeployWaterWall failed: %v", dErr)
							} else if localSrcIP != "" && localSrcIP != st.NodeWANIP {
								_ = a.store.Update(func(s *config.State) error {
									s.NodeWAN = wan
									s.NodeWANIP = localSrcIP
									return nil
								})
							}
						}
					}
					// Verify echo-request DROP sits strictly BELOW NFQUEUE and ABOVE UFW/ACCEPT!
					if !netops.IsICMPDropAtTop(st.Tunnel.IranIP) {
						netops.ApplyICMPDropRule(st.Tunnel.IranIP)
					}
					if netops.ValidatePort(st.Tunnel.InnerWG.Port) {
						_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-i", st.Tunnel.TunDev, "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.InnerWG.Port), "-j", "ACCEPT")
					}
				}
				healed, err := netops.CheckAndHealRouting("turkey", routeDev, st.Tunnel.TunDev, tunTrIP, "", st.Tunnel.WGSubnet, wan, 0, false, nil)
				if healed {
					log.Printf("[Node] Auto-healed Turkey NAT/return route on %s (err=%v)", routeDev, err)
				}
			}
			a.deployMu.Unlock()
		}
	}
}

func clientHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func decodeStrictJSON(r io.Reader, dst interface{}) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// auth supports dual-secret rotation (NodeSecret + PrevNodeSecret):
// once Master authenticates with the new NodeSecret, PrevNodeSecret is retired automatically.
func (a *Agent) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientHost(r)
		a.rateMu.Lock()
		att, ok := a.authRate[ip]
		if ok && time.Now().Before(att.WindowEnd) && att.Fails >= 10 {
			a.rateMu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed auth attempts"})
			return
		}
		a.rateMu.Unlock()

		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			a.recordAuthFail(ip)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		got := strings.TrimPrefix(hdr, "Bearer ")
		st := a.store.Snapshot()
		matchCur := len(st.NodeSecret) >= 16 && subtle.ConstantTimeCompare([]byte(got), []byte(st.NodeSecret)) == 1
		matchPrev := len(st.PrevNodeSecret) >= 16 && subtle.ConstantTimeCompare([]byte(got), []byte(st.PrevNodeSecret)) == 1
		if !matchCur && !matchPrev {
			a.recordAuthFail(ip)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if matchCur && st.PrevNodeSecret != "" {
			_ = a.store.Update(func(s *config.State) error {
				if s.NodeSecret == st.NodeSecret {
					s.PrevNodeSecret = ""
				}
				return nil
			})
		}

		a.rateMu.Lock()
		delete(a.authRate, ip)
		a.rateMu.Unlock()

		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		next(w, r)
	}
}

func (a *Agent) recordAuthFail(ip string) {
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	now := time.Now()
	if len(a.authRate) >= 1000 {
		for k, v := range a.authRate {
			if now.After(v.WindowEnd) {
				delete(a.authRate, k)
			}
		}
		if len(a.authRate) >= 1000 {
			for k := range a.authRate {
				delete(a.authRate, k)
				if len(a.authRate) < 800 {
					break
				}
			}
		}
	}
	att, ok := a.authRate[ip]
	if !ok || now.After(att.WindowEnd) {
		a.authRate[ip] = authAttempt{Fails: 1, WindowEnd: now.Add(2 * time.Minute)}
		return
	}
	att.Fails++
	a.authRate[ip] = att
}

func (a *Agent) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	st := a.store.Snapshot()
	svc := "waterwall.service"
	innerSvc := "wg-quick@" + st.Tunnel.InnerWG.Dev
	if st.Tunnel.Engine == "amneziawg" {
		svc = "awg-quick@" + st.Tunnel.TunDev
		innerSvc = ""
	}
	svcStatus := netops.ServiceStatus(svc)
	if innerSvc != "" && st.Tunnel.Deployed {
		svcStatus = svcStatus + " / " + netops.ServiceStatus(innerSvc)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":              true,
		"role":            "node",
		"version":         a.version,
		"server_time":     time.Now().Unix(),
		"public_ip":       st.NodePublicIP,
		"wan_if":          st.NodeWAN,
		"wan_local_ip":    st.NodeWANIP,
		"deployed":        st.Tunnel.Deployed,
		"engine":          st.Tunnel.Engine,
		"service":         svcStatus,
		"waterwall_ready": netops.CheckWaterWallInstalled(a.wwDir) == nil,
		"awg_ready":       netops.CheckAmneziaInstalledCached(),
		"system":          netops.GetSystemStats(),
	})
}

func (a *Agent) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req ProbeRequest
	if err := decodeStrictJSON(r.Body, &req); err != nil || !netops.ValidateIPv4(req.TargetIP) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid target_ip required"})
		return
	}
	if netops.IsDisallowedSSRFIP(net.ParseIP(req.TargetIP)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "probe target must be a public IPv4"})
		return
	}
	select {
	case a.probeSem <- struct{}{}:
		defer func() { <-a.probeSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "another probe is already in progress"})
		return
	}

	pathMTU, recMTU := netops.DiscoverSafeMTUCtx(r.Context(), req.TargetIP)
	pingRes := netops.PingProbeCtx(r.Context(), "", req.TargetIP, 5)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":              true,
		"path_mtu":        pathMTU,
		"recommended_mtu": recMTU,
		"ping":            pingRes,
	})
}

func validateNodeDeployReq(req DeployRequest) error {
	if req.Engine != "waterwall-ping" && req.Engine != "amneziawg" {
		return fmt.Errorf("unsupported engine: %q", req.Engine)
	}
	if req.TurkeyIP != "" && !netops.ValidateIPv4(req.TurkeyIP) {
		return errors.New("invalid turkey_ip")
	}
	tun := req.Tunnel
	if !netops.ValidateIPv4(tun.IranIP) || !netops.ValidateIPv4(tun.TunTrIP) || !netops.ValidateIPv4(tun.TunIrIP) {
		return errors.New("invalid IPv4 address in tunnel payload")
	}
	if !netops.ValidateInterface(tun.TunDev) || (tun.RouteDev != "" && !netops.ValidateInterface(tun.RouteDev)) {
		return errors.New("invalid tunnel interface name")
	}
	if _, err := netops.NormalizeCIDR(tun.WGSubnet); err != nil {
		return fmt.Errorf("invalid wg_subnet: %w", err)
	}
	if tun.TunMTU < 1280 || tun.TunMTU > 1440 {
		return errors.New("tun_mtu out of valid range (1280-1440)")
	}
	if req.Engine == "amneziawg" {
		awg := tun.AWG
		if !netops.ValidatePort(awg.Port) || !netops.ValidateWGKey(awg.TurkeyPriv) || !netops.ValidateWGKey(awg.IranPub) {
			return errors.New("invalid AmneziaWG keys or port")
		}
		if awg.PSK != "" && !netops.ValidateWGKey(awg.PSK) {
			return errors.New("invalid AmneziaWG PSK")
		}
		if awg.Jc < 0 || awg.Jc > 20 || awg.Jmin < 0 || awg.Jmax < awg.Jmin || awg.S1 < 0 || awg.S2 < 0 || awg.S1+56 == awg.S2 {
			return errors.New("invalid AmneziaWG obfuscation parameters")
		}
	} else {
		iwg := tun.InnerWG
		if !netops.ValidateInterface(iwg.Dev) || !netops.ValidatePort(iwg.Port) ||
			!netops.ValidateIPv4(iwg.TunTrIP) || !netops.ValidateIPv4(iwg.TunIrIP) ||
			!netops.ValidateWGKey(iwg.TurkeyPriv) || !netops.ValidateWGKey(iwg.IranPub) {
			return errors.New("invalid inner WireGuard parameters")
		}
		if iwg.PSK != "" && !netops.ValidateWGKey(iwg.PSK) {
			return errors.New("invalid inner WireGuard PSK")
		}
		if iwg.MTU < 1200 || iwg.MTU > 1380 {
			return errors.New("inner WireGuard MTU out of valid range (1200-1380)")
		}
	}
	return nil
}

func (a *Agent) handleDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req DeployRequest
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := validateNodeDeployReq(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if req.Engine == "amneziawg" {
		if err := netops.CheckAmneziaInstalled(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	} else {
		if err := netops.CheckWaterWallInstalled(a.wwDir); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}

	a.deployMu.Lock()
	defer a.deployMu.Unlock()

	st := a.store.Snapshot()
	prevTun := st.Tunnel
	var prevPrevTun *config.TunnelConfig
	if st.PrevTunnel != nil {
		cp := *st.PrevTunnel
		prevPrevTun = &cp
	}
	turkeyPub := req.TurkeyIP
	if !netops.ValidateIPv4(turkeyPub) {
		turkeyPub = st.NodePublicIP
	}
	wanIF := st.NodeWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = st.NodeWANIP
	}
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = turkeyPub
	}

	nextTun := req.Tunnel
	nextTun.AWG.IranPriv = ""
	nextTun.InnerWG.IranPriv = ""
	nextTun.Engine = req.Engine
	nextTun.Deployed = true
	nextTun.DeployedAt = time.Now().Unix()

	if err := a.store.Update(func(s *config.State) error {
		if prevTun.Deployed {
			pt := prevTun
			s.PrevTunnel = &pt
		}
		s.Tunnel = nextTun
		s.NodeWAN = wanIF
		s.NodeWANIP = localSrcIP
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "state save error: " + err.Error()})
		return
	}

	oldPorts := []int{prevTun.InnerWG.Port, prevTun.AWG.Port}
	netops.StopWaterWall(prevTun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(prevTun)
	netops.CleanupEngineRules("turkey", "", prevTun.WGSubnet, wanIF, prevTun.IranIP, oldPorts, prevTun.TunDev, prevTun.RouteDev, prevTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	var err error
	if req.Engine == "amneziawg" {
		err = netops.DeployAmneziaWG(a.dataDir, "turkey", nextTun, turkeyPub, wanIF)
	} else {
		err = netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", nextTun, localSrcIP, nextTun.IranIP, wanIF)
	}
	if err != nil {
		nextPorts := []int{nextTun.InnerWG.Port, nextTun.AWG.Port}
		netops.StopWaterWall(nextTun.InnerWG.Dev)
		netops.StopAmneziaWGForTunnel(nextTun)
		netops.CleanupEngineRules("turkey", "", nextTun.WGSubnet, wanIF, nextTun.IranIP, nextPorts, nextTun.TunDev, nextTun.RouteDev, nextTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

		_ = a.store.Update(func(s *config.State) error {
			s.Tunnel = prevTun
			s.PrevTunnel = prevPrevTun
			return nil
		})
		if prevTun.Deployed {
			log.Printf("[Node] Deploy failed (%v); rolling back locally to %s...", err, prevTun.Engine)
			if prevTun.Engine == "amneziawg" {
				_ = netops.DeployAmneziaWG(a.dataDir, "turkey", prevTun, turkeyPub, wanIF)
			} else {
				_ = netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", prevTun, localSrcIP, prevTun.IranIP, wanIF)
			}
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"engine":    req.Engine,
		"tun_dev":   nextTun.TunDev,
		"route_dev": nextTun.RouteDev,
	})
}

// handleRollback restores Turkey's locally stored PrevTunnel (preserving Turkey's own private keys
// so Master never needs to retain TurkeyPriv to execute a 2-sided rollback!).
func (a *Agent) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	a.deployMu.Lock()
	defer a.deployMu.Unlock()

	st := a.store.Snapshot()
	if st.PrevTunnel == nil || !st.PrevTunnel.Deployed {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no previous tunnel available for rollback"})
		return
	}
	prevTun := *st.PrevTunnel
	curTun := st.Tunnel
	wanIF := st.NodeWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = st.NodeWANIP
	}
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = st.NodePublicIP
	}

	curPorts := []int{curTun.InnerWG.Port, curTun.AWG.Port}
	netops.StopWaterWall(curTun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(curTun)
	netops.CleanupEngineRules("turkey", "", curTun.WGSubnet, wanIF, curTun.IranIP, curPorts, curTun.TunDev, curTun.RouteDev, curTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	var err error
	if prevTun.Engine == "amneziawg" {
		err = netops.DeployAmneziaWG(a.dataDir, "turkey", prevTun, st.NodePublicIP, wanIF)
	} else {
		err = netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", prevTun, localSrcIP, prevTun.IranIP, wanIF)
	}
	if err != nil {
		prevPorts := []int{prevTun.InnerWG.Port, prevTun.AWG.Port}
		netops.StopWaterWall(prevTun.InnerWG.Dev)
		netops.StopAmneziaWGForTunnel(prevTun)
		netops.CleanupEngineRules("turkey", "", prevTun.WGSubnet, wanIF, prevTun.IranIP, prevPorts, prevTun.TunDev, prevTun.RouteDev, prevTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")
		_ = a.store.Update(func(s *config.State) error {
			s.Tunnel.Deployed = false
			s.PrevTunnel = nil
			return nil
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rollback failed: " + err.Error()})
		return
	}
	_ = a.store.Update(func(s *config.State) error {
		s.Tunnel = prevTun
		s.PrevTunnel = nil
		s.NodeWAN = wanIF
		s.NodeWANIP = localSrcIP
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "engine": prevTun.Engine})
}

func (a *Agent) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	a.deployMu.Lock()
	defer a.deployMu.Unlock()

	st := a.store.Snapshot()
	if !st.Tunnel.Deployed {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no tunnel deployed"})
		return
	}
	wanIF := st.NodeWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = st.NodeWANIP
	}
	ipChanged := localSrcIP != "" && localSrcIP != st.NodeWANIP

	var err error
	if st.Tunnel.Engine == "amneziawg" {
		err = netops.DeployAmneziaWG(a.dataDir, "turkey", st.Tunnel, st.NodePublicIP, wanIF)
	} else if !ipChanged {
		err = netops.QuickRestartWaterWall(a.wwDir, "turkey", st.Tunnel, wanIF)
		if err == nil {
			netops.ApplyICMPDropRule(st.Tunnel.IranIP)
			if netops.ValidatePort(st.Tunnel.InnerWG.Port) {
				_ = netops.EnsureIptablesTopRule("filter", "INPUT", "-i", st.Tunnel.TunDev, "-p", "udp", "--dport", strconv.Itoa(st.Tunnel.InnerWG.Port), "-j", "ACCEPT")
			}
		} else {
			err = netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", st.Tunnel, localSrcIP, st.Tunnel.IranIP, wanIF)
		}
	} else {
		err = netops.DeployWaterWall(a.wwDir, a.dataDir, "turkey", st.Tunnel, localSrcIP, st.Tunnel.IranIP, wanIF)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if ipChanged || wanIF != st.NodeWAN {
		_ = a.store.Update(func(s *config.State) error {
			s.NodeWAN = wanIF
			s.NodeWANIP = localSrcIP
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Agent) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	a.deployMu.Lock()
	defer a.deployMu.Unlock()

	st := a.store.Snapshot()
	tun := st.Tunnel
	wanIF := st.NodeWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	ports := []int{tun.InnerWG.Port, tun.AWG.Port}
	netops.StopWaterWall(tun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(tun)
	netops.CleanupEngineRules("turkey", "", tun.WGSubnet, wanIF, tun.IranIP, ports, tun.TunDev, tun.RouteDev, tun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	_ = a.store.Update(func(s *config.State) error {
		s.Tunnel.Deployed = false
		s.PrevTunnel = nil
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleRotateSecret keeps PrevNodeSecret valid until Master authenticates with the new secret (zero lockout risk!).
func (a *Agent) handleRotateSecret(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	newSecret := config.RandomHex(32)
	if err := a.store.Update(func(s *config.State) error {
		// Preserve existing PrevNodeSecret on retry so a dropped response + retry never locks out Master!
		if s.PrevNodeSecret == "" {
			s.PrevNodeSecret = s.NodeSecret
		}
		s.NodeSecret = newSecret
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "secret": newSecret})
}

func (a *Agent) handleTelegramRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	select {
	case a.tgSem <- struct{}{}:
		defer func() { <-a.tgSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "telegram relay busy"})
		return
	}

	var req TelegramRelayRequest
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid telegram relay request"})
		return
	}
	if !netops.ValidateBotToken(req.BotToken) || !netops.ValidateChatID(req.ChatID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid bot_token or chat_id format"})
		return
	}
	text := req.Text
	useHTML := true
	if len([]rune(text)) > 4000 {
		text = netops.TruncateUTF8(text, 3900)
		useHTML = false // Never send half-sliced HTML tags to Telegram
	}

	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", strings.TrimSpace(req.BotToken))
	form := url.Values{}
	form.Set("chat_id", strings.TrimSpace(req.ChatID))
	form.Set("text", text)
	if useHTML {
		form.Set("parse_mode", "HTML")
	}
	form.Set("disable_web_page_preview", "true")

	httpReq, rErr := http.NewRequestWithContext(r.Context(), http.MethodPost, apiURL, strings.NewReader(form.Encode()))
	if rErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": netops.SanitizeSecrets(rErr.Error())})
		return
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := netops.SafeHTTPClient().Do(httpReq)
	if err != nil {
		// Strictly redact bot token from *url.Error before returning/logging!
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": netops.SanitizeSecrets(err.Error())})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		var tgErr struct {
			Description string `json:"description"`
		}
		if json.Unmarshal(body, &tgErr) == nil && tgErr.Description != "" {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("telegram (%d): %s", resp.StatusCode, netops.SanitizeSecrets(tgErr.Description))})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("telegram status %d", resp.StatusCode)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Agent) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	st := a.store.Snapshot()
	svc := "waterwall.service"
	extra := filepath.Join(a.wwDir, "log", "core.log")
	innerLog := ""
	if st.Tunnel.Engine == "amneziawg" {
		svc = "awg-quick@" + st.Tunnel.TunDev
		extra = ""
	} else {
		innerDev := st.Tunnel.InnerWG.Dev
		if innerDev == "" {
			innerDev = "wgtun0"
		}
		innerLog = "\n--- Inner Encrypted WG (" + innerDev + ") ---\n" + netops.ReadServiceLogs("wg-quick@"+innerDev, "", 30)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"tunnel": netops.ReadServiceLogs(svc, extra, 50) + innerLog,
		"agent":  netops.ReadServiceLogs("ww-game-panel.service", "", 50),
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
