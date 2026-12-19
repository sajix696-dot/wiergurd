package master

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/netops"
	"ww-game-panel/internal/pairing"
	"ww-game-panel/internal/web"
)

var (
	errPeerNotFound = errors.New("peer not found")
	errNodeNotFound = errors.New("node not found")
)

type ctxKey string

const ctxKeyIsAPIKey ctxKey = "is_api_key"

type sessionInfo struct {
	CSRFToken string
	ExpiresAt time.Time
	LastSeen  time.Time
}

type loginAttempt struct {
	FailCount int
	InFlight  int
	WindowEnd time.Time
}

type sysStatsCache struct {
	mu           sync.Mutex
	updatedAt    time.Time
	iranSys      map[string]interface{}
	tunSvcStatus string
	wgSvcStatus  string
	blockedPkts  uint64
}

type Server struct {
	store       *config.Store
	pool        *NodeClientPool
	deployMu    sync.Mutex
	quotaMu     sync.Mutex
	syncMu      sync.Mutex
	watchdog    *Watchdog
	probeSem    chan struct{}
	discoverSem chan struct{}
	restoreSem  chan struct{}
	qrSem       chan struct{}
	bgWG        sync.WaitGroup
	dataDir     string
	wwDir       string
	useTLS      bool
	trustProxy  bool
	cookiePath  string
	statsCache  sysStatsCache

	sessMu   sync.RWMutex
	sessions map[string]sessionInfo

	rateMu     sync.Mutex
	loginRate  map[string]loginAttempt
	apiKeyRate map[string]loginAttempt
}

func NewServer(store *config.Store, dataDir, wwDir string, trustProxy bool) *Server {
	pool := NewNodeClientPool()
	s := &Server{
		store:       store,
		pool:        pool,
		probeSem:    make(chan struct{}, 1),
		discoverSem: make(chan struct{}, 1),
		restoreSem:  make(chan struct{}, 1),
		qrSem:       make(chan struct{}, 4),
		dataDir:     dataDir,
		wwDir:       wwDir,
		trustProxy:  trustProxy,
		sessions:    make(map[string]sessionInfo),
		loginRate:   make(map[string]loginAttempt),
		apiKeyRate:  make(map[string]loginAttempt),
	}
	s.watchdog = NewWatchdog(store, pool, &s.deployMu, &s.quotaMu, &s.syncMu, dataDir, wwDir)
	return s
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

func (s *Server) auditLog(r *http.Request, action, detail string) {
	actor := "admin"
	if isAPIKey, _ := r.Context().Value(ctxKeyIsAPIKey).(bool); isAPIKey {
		actor = "api_key"
	}
	safeIP := netops.SanitizeSingleLine(s.clientIPOf(r), 64)
	safeDetail := netops.SanitizeSingleLine(netops.SanitizeSecrets(detail), 256)
	log.Printf("[AUDIT] ip=%s actor=%s action=%s %s", safeIP, actor, action, safeDetail)
}

func (s *Server) isFromTrustedProxy(r *http.Request) bool {
	if !s.trustProxy {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

func (s *Server) isSecureRequest(r *http.Request) bool {
	if s.useTLS || r.TLS != nil {
		return true
	}
	if s.isFromTrustedProxy(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return false
}

func normalizeBasePath(basePath string) string {
	if basePath == "" {
		return "/"
	}
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	for strings.Contains(basePath, "//") {
		basePath = strings.ReplaceAll(basePath, "//", "/")
	}
	if basePath != "/" {
		basePath = strings.TrimRight(basePath, "/")
	}
	if basePath == "" {
		return "/"
	}
	return basePath
}

func (s *Server) Handler(basePath string) (http.Handler, error) {
	basePath = normalizeBasePath(basePath)
	if basePath == "/" {
		s.cookiePath = "/"
	} else {
		s.cookiePath = basePath + "/"
	}

	prefix := ""
	if basePath != "/" {
		prefix = basePath
	}

	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc(prefix+"/api/login", s.handleLogin)
	mux.HandleFunc(prefix+"/api/logout", s.requireAuth(false, 64<<10, s.handleLogout))
	mux.HandleFunc(prefix+"/api/auth-check", s.handleAuthCheck)

	// Endpoints allowed for BOTH Admin Session AND Least-Privilege X-API-Key (Telegram sales bot)
	mux.HandleFunc(prefix+"/api/overview", s.requireAuth(true, 64<<10, s.handleOverview))
	mux.HandleFunc(prefix+"/api/peers", s.requireAuth(true, 64<<10, s.handlePeers))
	mux.HandleFunc(prefix+"/api/peers/update", s.requireAuth(true, 64<<10, s.handlePeerUpdate))
	mux.HandleFunc(prefix+"/api/peers/toggle", s.requireAuth(true, 64<<10, s.handlePeerToggle))
	mux.HandleFunc(prefix+"/api/peers/rotate-keys", s.requireAuth(true, 64<<10, s.handlePeerRotateKeys))
	mux.HandleFunc(prefix+"/api/peers/delete", s.requireAuth(true, 64<<10, s.handlePeerDelete))
	mux.HandleFunc(prefix+"/api/peers/config", s.requireAuth(true, 64<<10, s.handlePeerConfig))
	mux.HandleFunc(prefix+"/api/peers/qr", s.requireAuth(true, 64<<10, s.handlePeerQR))

	// Admin-Session-ONLY endpoints
	mux.HandleFunc(prefix+"/api/node/pair", s.requireAuth(false, 64<<10, s.handleNodePair))
	mux.HandleFunc(prefix+"/api/node/select", s.requireAuth(false, 64<<10, s.handleNodeSelect))
	mux.HandleFunc(prefix+"/api/node/delete", s.requireAuth(false, 64<<10, s.handleNodeDelete))
	mux.HandleFunc(prefix+"/api/node/rotate-secret", s.requireAuth(false, 64<<10, s.handleNodeRotateSecret))
	mux.HandleFunc(prefix+"/api/node/probe", s.requireAuth(false, 64<<10, s.handleNodeProbe))
	mux.HandleFunc(prefix+"/api/tunnel/deploy", s.requireAuth(false, 64<<10, s.handleTunnelDeploy))
	mux.HandleFunc(prefix+"/api/tunnel/restart", s.requireAuth(false, 64<<10, s.handleTunnelRestart))
	mux.HandleFunc(prefix+"/api/tunnel/stop", s.requireAuth(false, 64<<10, s.handleTunnelStop))

	mux.HandleFunc(prefix+"/api/ipset", s.requireAuth(false, 64<<10, s.handleIPSet))
	mux.HandleFunc(prefix+"/api/ipset/toggle", s.requireAuth(false, 64<<10, s.handleIPSetToggle))
	mux.HandleFunc(prefix+"/api/ipset/add", s.requireAuth(false, 256<<10, s.handleIPSetAdd))
	mux.HandleFunc(prefix+"/api/ipset/remove", s.requireAuth(false, 64<<10, s.handleIPSetRemove))
	mux.HandleFunc(prefix+"/api/ipset/discover", s.requireAuth(false, 64<<10, s.handleIPSetDiscover))

	mux.HandleFunc(prefix+"/api/settings/watchdog", s.requireAuth(false, 64<<10, s.handleWatchdogSettings))
	mux.HandleFunc(prefix+"/api/settings/telegram-test", s.requireAuth(false, 64<<10, s.handleTelegramTest))
	mux.HandleFunc(prefix+"/api/settings/password", s.requireAuth(false, 64<<10, s.handleChangePassword))
	mux.HandleFunc(prefix+"/api/settings/apikey", s.requireAuth(false, 64<<10, s.handleGetAPIKey))
	mux.HandleFunc(prefix+"/api/settings/apikey-rotate", s.requireAuth(false, 64<<10, s.handleRotateAPIKey))

	mux.HandleFunc(prefix+"/api/logs", s.requireAuth(false, 64<<10, s.handleLogs))
	mux.HandleFunc(prefix+"/api/backup", s.requireAuth(false, 64<<10, s.handleBackup))
	mux.HandleFunc(prefix+"/api/restore", s.requireAuth(false, 10<<20, s.handleRestore))

	staticSub, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(staticSub))

	if prefix == "" {
		mux.Handle("/", fileServer)
		return s.securityHeaders(mux), nil
	}

	mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, prefix+"/", http.StatusFound)
	})
	mux.Handle(prefix+"/", http.StripPrefix(prefix+"/", fileServer))

	rootMux := http.NewServeMux()
	rootMux.Handle(prefix, s.securityHeaders(mux))
	rootMux.Handle(prefix+"/", s.securityHeaders(mux))
	rootMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	return rootMux, nil
}

func (s *Server) Start(ctx context.Context, listenAddr, basePath string, useTLS bool) error {
	s.useTLS = useTLS
	basePath = normalizeBasePath(basePath)

	if err := s.store.Update(func(st *config.State) error {
		st.Mode = "master"
		st.ListenAddr = listenAddr
		st.BasePath = basePath
		wanChanged := false
		if st.Tunnel.IranWAN == "" || !netops.InterfaceExists(st.Tunnel.IranWAN) {
			st.Tunnel.IranWAN = netops.DetectWANInterface()
			wanChanged = true
		}
		if wanChanged || st.Tunnel.IranWANIP == "" {
			if lip := netops.DetectWANLocalIP(st.Tunnel.IranWAN); netops.ValidateIPv4(lip) {
				st.Tunnel.IranWANIP = lip
			}
		}
		if st.Tunnel.IranIP == "" {
			st.Tunnel.IranIP = netops.DetectPublicIP()
		}
		return nil
	}); err != nil {
		log.Printf("[Master] Warning saving initial state: %v", err)
	}

	handler, err := s.Handler(basePath)
	if err != nil {
		return err
	}

	s.bgWG.Add(2)
	go func() {
		defer s.bgWG.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Master] Panic recovered in recoverOnBoot: %v", r)
			}
		}()
		s.recoverOnBoot(ctx)
	}()
	go func() {
		defer s.bgWG.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Master] Panic recovered in sessionGCLoop: %v", r)
			}
		}()
		s.sessionGCLoop(ctx)
	}()
	s.watchdog.Start(ctx)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      190 * time.Second, // Covers full 2-sided Deploy + 55s Rollback safely
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	proto := "http"
	if useTLS {
		proto = "https"
	}
	prefix := ""
	if basePath != "/" {
		prefix = basePath
	}
	log.Printf("[Master] Web Panel listening on %s://%s%s/", proto, listenAddr, prefix)

	if useTLS {
		st := s.store.Snapshot()
		certPath := filepath.Join(s.dataDir, "master.crt")
		keyPath := filepath.Join(s.dataDir, "master.key")
		if _, err := pairing.EnsureTLSCert(certPath, keyPath, st.Tunnel.IranIP, "localhost"); err != nil {
			return err
		}
		err = srv.ListenAndServeTLS(certPath, keyPath)
	} else {
		err = srv.ListenAndServe()
	}

	<-shutdownDone
	s.watchdog.Wait()
	s.bgWG.Wait()
	_ = s.store.FlushMetrics()
	s.pool.CloseAll()

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		if s.isSecureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
}

func (s *Server) syncKernelWG() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	fresh := s.store.Snapshot()
	if !fresh.Tunnel.Deployed {
		return nil
	}
	return netops.SyncIranWireGuard(fresh.Tunnel, s.dataDir, fresh.Peers, fresh.SplitLock, fresh.GameSubnets)
}

func (s *Server) syncKernelWGPeersOnly() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	fresh := s.store.Snapshot()
	if !fresh.Tunnel.Deployed {
		return nil
	}
	return netops.SyncIranWireGuardPeersOnly(fresh.Tunnel, s.dataDir, fresh.Peers, fresh.SplitLock, fresh.GameSubnets)
}

func (s *Server) syncKernelSplitLock() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	fresh := s.store.Snapshot()
	routeDev, _, _, _ := activeTunnelProbeTarget(fresh.Tunnel)
	return netops.ApplySplitLock(fresh.Tunnel.WGDev, routeDev, fresh.SplitLock, fresh.GameSubnets)
}

func (s *Server) syncKernelIPSetOnly() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	fresh := s.store.Snapshot()
	if !fresh.SplitLock {
		return nil
	}
	return netops.SyncIPSetAtomic(fresh.GameSubnets)
}

func (s *Server) restoreWGConfFromState() {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	fresh := s.store.Snapshot()
	if fresh.Tunnel.Deployed {
		netops.RewriteWGConfFromState(fresh.Tunnel, s.dataDir, fresh.Peers)
	}
}

func (s *Server) invalidateStatsCache() {
	s.statsCache.mu.Lock()
	s.statsCache.updatedAt = time.Time{}
	s.statsCache.mu.Unlock()
}

func (s *Server) recoverOnBoot(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}
	if !s.deployMu.TryLock() {
		return
	}
	defer s.deployMu.Unlock()

	st := s.store.Snapshot()
	if !st.Tunnel.Deployed {
		return
	}
	wan := st.Tunnel.IranWAN
	if wan == "" || !netops.InterfaceExists(wan) {
		wan = netops.DetectWANInterface()
	}
	_, _ = netops.ApplyGamingSysctl()
	routeDev, targetIP, _, _ := activeTunnelProbeTarget(st.Tunnel)
	if err := netops.WaitForInterfaceCtx(ctx, routeDev, 10*time.Second); err != nil && ctx.Err() != nil {
		return
	}
	if st.Tunnel.Engine == "waterwall-ping" && st.Tunnel.DeployedNodeIP != "" {
		netops.ApplyOuterICMPNoTrack(st.Tunnel.DeployedNodeIP)
	}
	_ = netops.ApplyTunnelRouting("iran", routeDev, st.Tunnel.TunDev, targetIP, st.Tunnel.WGSubnet, wan)
	s.syncMu.Lock()
	fresh := s.store.Snapshot()
	if fresh.Tunnel.Deployed {
		fRouteDev, _, _, _ := activeTunnelProbeTarget(fresh.Tunnel)
		netops.ApplyWGForwardingRules(fresh.Tunnel.WGDev, fRouteDev, fresh.Tunnel.WGPort, fresh.SplitLock, fresh.GameSubnets)
	}
	s.syncMu.Unlock()
}

func (s *Server) sessionGCLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			s.sessMu.Lock()
			for k, v := range s.sessions {
				if now.After(v.ExpiresAt) || now.Sub(v.LastSeen) > 4*time.Hour {
					delete(s.sessions, k)
				}
			}
			s.sessMu.Unlock()

			s.rateMu.Lock()
			for ip, att := range s.loginRate {
				if att.InFlight <= 0 && now.After(att.WindowEnd) {
					delete(s.loginRate, ip)
				}
			}
			for ip, att := range s.apiKeyRate {
				if now.After(att.WindowEnd) {
					delete(s.apiKeyRate, ip)
				}
			}
			s.rateMu.Unlock()
		}
	}
}

// clientIPOf prevents X-Forwarded-For/X-Real-IP spoofing behind Nginx/Caddy by scanning
// X-Forwarded-For from RIGHT to LEFT first, falling back to X-Real-IP only if XFF is absent.
func (s *Server) clientIPOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.isFromTrustedProxy(r) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			var lastValid string
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				ip := net.ParseIP(cand)
				if ip == nil {
					continue
				}
				if lastValid == "" {
					lastValid = ip.String()
				}
				if !ip.IsLoopback() && !ip.IsPrivate() {
					return ip.String()
				}
			}
			if lastValid != "" {
				return lastValid
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}

func evictRateMap(m map[string]loginAttempt, now time.Time) {
	if len(m) < 1000 {
		return
	}
	for k, v := range m {
		if v.InFlight <= 0 && now.After(v.WindowEnd) {
			delete(m, k)
		}
	}
	if len(m) >= 1000 {
		for k, v := range m {
			if v.InFlight <= 0 {
				delete(m, k)
				if len(m) < 800 {
					break
				}
			}
		}
	}
}

func (s *Server) acquireLoginSlot(ip string) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	evictRateMap(s.loginRate, now)
	att, ok := s.loginRate[ip]
	if ok && now.Before(att.WindowEnd) {
		if att.FailCount >= 5 || att.InFlight >= 2 {
			return false
		}
		att.InFlight++
		s.loginRate[ip] = att
		return true
	}
	s.loginRate[ip] = loginAttempt{FailCount: 0, InFlight: 1, WindowEnd: now.Add(2 * time.Minute)}
	return true
}

func (s *Server) releaseLoginSlot(ip string, failed bool) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	att, ok := s.loginRate[ip]
	if !ok {
		return
	}
	if att.InFlight > 0 {
		att.InFlight--
	}
	if failed {
		att.FailCount++
		att.WindowEnd = time.Now().Add(2 * time.Minute)
		s.loginRate[ip] = att
	} else {
		delete(s.loginRate, ip)
	}
}

func (s *Server) releaseLoginSlotNoReset(ip string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	att, ok := s.loginRate[ip]
	if !ok {
		return
	}
	if att.InFlight > 0 {
		att.InFlight--
	}
	s.loginRate[ip] = att
}

func (s *Server) isAPIKeyBlocked(ip string) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	att, ok := s.apiKeyRate[ip]
	return ok && time.Now().Before(att.WindowEnd) && att.FailCount >= 20
}

func (s *Server) recordAPIKeyFail(ip string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	evictRateMap(s.apiKeyRate, now)
	att, ok := s.apiKeyRate[ip]
	if !ok || now.After(att.WindowEnd) {
		s.apiKeyRate[ip] = loginAttempt{FailCount: 1, WindowEnd: now.Add(2 * time.Minute)}
		return
	}
	att.FailCount++
	s.apiKeyRate[ip] = att
}

// authStatus uses zero-alloc s.store.APIKey() and RLock-first session lookup (updates LastSeen at most once/min).
func (s *Server) authStatus(r *http.Request, allowAPIKey bool, touchSession bool) (bool, bool, bool, string) {
	if allowAPIKey {
		if key := r.Header.Get("X-API-Key"); key != "" {
			ip := s.clientIPOf(r)
			if s.isAPIKeyBlocked(ip) {
				return false, false, true, ""
			}
			apiKey := s.store.APIKey()
			if apiKey != "" && subtle.ConstantTimeCompare([]byte(key), []byte(apiKey)) == 1 {
				s.rateMu.Lock()
				delete(s.apiKeyRate, ip)
				s.rateMu.Unlock()
				return true, true, false, ""
			}
			s.recordAPIKeyFail(ip)
		}
	}

	cookie, err := r.Cookie("wwg_session")
	if err != nil || cookie.Value == "" {
		return false, false, false, ""
	}
	now := time.Now()

	s.sessMu.RLock()
	info, ok := s.sessions[cookie.Value]
	s.sessMu.RUnlock()

	if !ok {
		return false, false, false, ""
	}
	if now.After(info.ExpiresAt) || now.Sub(info.LastSeen) > 4*time.Hour {
		s.sessMu.Lock()
		delete(s.sessions, cookie.Value)
		s.sessMu.Unlock()
		return false, false, false, ""
	}
	if touchSession && now.Sub(info.LastSeen) > time.Minute {
		s.sessMu.Lock()
		if cur, exists := s.sessions[cookie.Value]; exists {
			cur.LastSeen = now
			s.sessions[cookie.Value] = cur
		}
		s.sessMu.Unlock()
	}
	return true, false, false, info.CSRFToken
}

func (s *Server) requireAuth(allowAPIKey bool, maxBodyBytes int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok, isAPIKey, rateLimited, csrf := s.authStatus(r, allowAPIKey, true)
		if rateLimited {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many invalid API key attempts"})
			return
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if !isAPIKey && r.Method != http.MethodGet && r.Method != http.MethodHead {
			gotCSRF := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(csrf)) != 1 {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid or missing CSRF token"})
				return
			}
		}
		if maxBodyBytes > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		if isAPIKey {
			r = r.WithContext(context.WithValue(r.Context(), ctxKeyIsAPIKey, true))
		}
		next(w, r)
	}
}

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	// Do NOT touch LastSeen or apiKeyRate on passive auth-check
	ok, _, _, csrf := s.authStatus(r, false, false)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": ok,
		"csrf_token":    csrf,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	// Strict Login CSRF defense: require application/json and reject cross-site fetches
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site login blocked"})
		return
	}

	ip := s.clientIPOf(r)
	if !s.acquireLoginSlot(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "تعداد تلاش ناموفق زیاد است؛ ۲ دقیقه صبر کنید"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil || len(req.Password) > 256 {
		s.releaseLoginSlot(ip, true)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	st := s.store.Snapshot()

	userMatch := subtle.ConstantTimeCompare([]byte(req.Username), []byte(st.AdminUser)) == 1
	var passMatch bool
	if userMatch {
		passMatch = config.VerifyPassword(st.PasswordHash, req.Password)
	} else {
		config.DummyVerify(req.Password)
		passMatch = false
	}

	if !userMatch || !passMatch {
		s.releaseLoginSlot(ip, true)
		s.auditLog(r, "login_failed", fmt.Sprintf("user=%q", netops.SanitizeSingleLine(req.Username, 32)))
		time.Sleep(250 * time.Millisecond)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "نام کاربری یا رمز عبور اشتباه است"})
		return
	}
	s.releaseLoginSlot(ip, false)

	if !strings.HasPrefix(st.PasswordHash, "pbkdf2-sha256$") {
		newHash := config.HashPassword(req.Password)
		_ = s.store.Update(func(state *config.State) error {
			if state.PasswordHash == st.PasswordHash {
				state.PasswordHash = newHash
			}
			return nil
		})
	}
	_ = os.Remove(filepath.Join(s.dataDir, ".initial_credentials"))

	if oldC, err := r.Cookie("wwg_session"); err == nil && oldC.Value != "" {
		s.sessMu.Lock()
		delete(s.sessions, oldC.Value)
		s.sessMu.Unlock()
	}

	tok := config.RandomHex(32)
	csrf := config.RandomHex(24)
	s.sessMu.Lock()
	now := time.Now()
	for k, v := range s.sessions {
		if now.After(v.ExpiresAt) || now.Sub(v.LastSeen) > 4*time.Hour {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 200 {
		var oldestK string
		var oldestExp time.Time
		for k, v := range s.sessions {
			if oldestK == "" || v.ExpiresAt.Before(oldestExp) {
				oldestK = k
				oldestExp = v.ExpiresAt
			}
		}
		if oldestK != "" {
			delete(s.sessions, oldestK)
		}
	}
	s.sessions[tok] = sessionInfo{
		CSRFToken: csrf,
		ExpiresAt: now.Add(24 * time.Hour),
		LastSeen:  now,
	}
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "wwg_session",
		Value:    tok,
		Path:     s.cookiePath,
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	s.auditLog(r, "login_ok", fmt.Sprintf("user=%q", netops.SanitizeSingleLine(req.Username, 32)))
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "csrf_token": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if c, err := r.Cookie("wwg_session"); err == nil {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "wwg_session",
		Value:    "",
		Path:     s.cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) getCachedSysStats(st config.State) (map[string]interface{}, string, string, uint64) {
	s.statsCache.mu.Lock()
	defer s.statsCache.mu.Unlock()
	if time.Since(s.statsCache.updatedAt) < 4*time.Second && s.statsCache.iranSys != nil {
		return s.statsCache.iranSys, s.statsCache.tunSvcStatus, s.statsCache.wgSvcStatus, s.statsCache.blockedPkts
	}
	_, _, svc, innerSvc := activeTunnelProbeTarget(st.Tunnel)
	tunSvc := netops.ServiceStatus(svc)
	if innerSvc != "" && st.Tunnel.Deployed {
		tunSvc = tunSvc + " / " + netops.ServiceStatus(innerSvc)
	}
	s.statsCache.iranSys = netops.GetSystemStats()
	s.statsCache.tunSvcStatus = tunSvc
	s.statsCache.wgSvcStatus = netops.ServiceStatus("wg-quick@" + st.Tunnel.WGDev)
	s.statsCache.blockedPkts = netops.BlockedPacketCount()
	s.statsCache.updatedAt = time.Now()
	return s.statsCache.iranSys, s.statsCache.tunSvcStatus, s.statsCache.wgSvcStatus, s.statsCache.blockedPkts
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	st := s.store.Snapshot()
	now := time.Now().Unix()

	var dump map[string]netops.WGPeerDump
	if st.Tunnel.Deployed && len(st.Peers) > 0 {
		dump = netops.ReadWGDumpCached(st.Tunnel.WGDev)
	}
	onlinePeers := 0
	for _, p := range st.Peers {
		if !p.Enabled {
			continue
		}
		hs := p.LastHandshake
		if d, ok := dump[p.PublicKey]; ok && d.LatestHandshake > hs {
			hs = d.LatestHandshake
		}
		if hs > 0 && (now-hs) < 180 {
			onlinePeers++
		}
	}

	if isAPIKey, _ := r.Context().Value(ctxKeyIsAPIKey).(bool); isAPIKey {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"tunnel_deployed": st.Tunnel.Deployed,
			"engine":          st.Tunnel.Engine,
			"watchdog":        s.watchdog.Status(),
			"total_peers":     len(st.Peers),
			"online_peers":    onlinePeers,
			"split_lock":      st.SplitLock,
			"server_now":      now,
		})
		return
	}

	iranSys, tunSvcStatus, wgSvcStatus, blockedPkts := s.getCachedSysStats(st)
	nodeOnline, nodeHealth := s.watchdog.CachedNodeHealth()

	safeNodes := make([]config.NodeConfig, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		n.Secret = ""
		safeNodes = append(safeNodes, n)
	}
	safeNode := st.PairedNode
	safeNode.Secret = ""

	safeTunnel := st.Tunnel
	safeTunnel.AWG.IranPriv = ""
	safeTunnel.AWG.TurkeyPriv = ""
	safeTunnel.AWG.PSK = ""
	safeTunnel.InnerWG.IranPriv = ""
	safeTunnel.InnerWG.TurkeyPriv = ""
	safeTunnel.InnerWG.PSK = ""

	safeWD := st.Watchdog
	tgTokenSet := safeWD.TGBotToken != ""
	safeWD.TGBotToken = ""

	metricRange := r.URL.Query().Get("range")
	windowSec := int64(30 * 60)
	switch metricRange {
	case "3h":
		windowSec = 3 * 3600
	case "12h":
		windowSec = 12 * 3600
	case "24h":
		windowSec = 24 * 3600
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"iran_system":      iranSys,
		"awg_ready":        netops.CheckAmneziaInstalledCached(),
		"tunnel_service":   tunSvcStatus,
		"wg_service":       wgSvcStatus,
		"tunnel":           safeTunnel,
		"node":             safeNode,
		"nodes":            safeNodes,
		"active_node_id":   st.ActiveNodeID,
		"deployed_node_id": st.Tunnel.DeployedNodeID,
		"node_online":      nodeOnline,
		"node_health":      nodeHealth,
		"watchdog":         s.watchdog.Status(),
		"watchdog_config":  safeWD,
		"tg_token_set":     tgTokenSet,
		"metrics":          s.store.DownsampledMetricsSince(now-windowSec, 240),
		"range_sec":        windowSec,
		"server_now":       now,
		"total_peers":      len(st.Peers),
		"online_peers":     onlinePeers,
		"split_lock":       st.SplitLock,
		"blocked_packets":  blockedPkts,
		"base_path":        st.BasePath,
	})
}

func (s *Server) handleNodePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	p, err := pairing.DecodeNodeToken(req.Token)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	nodeName := netops.SanitizeSingleLine(req.Name, 64)
	if nodeName == "" {
		nodeName = "Exit-" + p.IP
	}
	nodeCfg := config.NodeConfig{
		ID:           config.RandomHex(6),
		Enabled:      true,
		Name:         nodeName,
		IP:           p.IP,
		Port:         p.Port,
		Secret:       p.Secret,
		CertFP:       p.CertFP,
		WANInterface: p.WANInterface,
		PairedAt:     time.Now().Unix(),
	}

	nc := NewNodeClient(nodeCfg)
	defer nc.Close()
	health, err := nc.Health(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "اتصال امن به نود خارج برقرار نشد: " + err.Error()})
		return
	}

	var oldNode config.NodeConfig
	if err := s.store.Update(func(st *config.State) error {
		replaced := false
		for i := range st.Nodes {
			if st.Nodes[i].IP == nodeCfg.IP && st.Nodes[i].Port == nodeCfg.Port {
				oldNode = st.Nodes[i]
				nodeCfg.ID = st.Nodes[i].ID
				st.Nodes[i] = nodeCfg
				replaced = true
				break
			}
		}
		if !replaced {
			if len(st.Nodes) >= 20 {
				return fmt.Errorf("حداکثر ۲۰ نود خارج قابل ثبت است")
			}
			st.Nodes = append(st.Nodes, nodeCfg)
		}
		st.ActiveNodeID = nodeCfg.ID
		st.PairedNode = nodeCfg
		return nil
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if oldNode.IP != "" {
		s.pool.Remove(oldNode)
	}
	s.auditLog(r, "node_pair", fmt.Sprintf("node=%q ip=%s:%d", nodeCfg.Name, nodeCfg.IP, nodeCfg.Port))
	s.watchdog.RefreshNodeHealthNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "node_id": nodeCfg.ID, "health": health})
}

func (s *Server) handleNodeSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if err := s.store.Update(func(st *config.State) error {
		for _, n := range st.Nodes {
			if n.ID == req.ID {
				st.ActiveNodeID = n.ID
				st.PairedNode = n
				return nil
			}
		}
		return fmt.Errorf("نود مورد نظر یافت نشد")
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.watchdog.RefreshNodeHealthNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	s.deployMu.Lock()
	defer s.deployMu.Unlock()

	var removedNode config.NodeConfig
	if err := s.store.Update(func(st *config.State) error {
		if st.Tunnel.Deployed && st.Tunnel.DeployedNodeID == req.ID {
			return fmt.Errorf("تانل زنده هم‌اکنون روی این نود فعال است؛ ابتدا تانل را روی نود دیگری مستقر یا متوقف کنید")
		}
		found := false
		next := make([]config.NodeConfig, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			if n.ID == req.ID {
				removedNode = n
				found = true
				continue
			}
			next = append(next, n)
		}
		if !found {
			return errNodeNotFound
		}
		st.Nodes = next
		return nil
	}); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errNodeNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if removedNode.IP != "" {
		s.pool.Remove(removedNode)
	}
	s.auditLog(r, "node_delete", fmt.Sprintf("node_id=%s", req.ID))
	s.watchdog.RefreshNodeHealthNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNodeRotateSecret(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}

	s.deployMu.Lock()
	defer s.deployMu.Unlock()

	st := s.store.Snapshot()
	nodeCfg, ok := st.FindNodeByID(req.ID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "نود یافت نشد"})
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()

	newSec, err := s.pool.Get(nodeCfg).RotateSecret(opCtx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "خطا در چرخش کلید روی نود خارج: " + err.Error()})
		return
	}
	if err := s.store.Update(func(state *config.State) error {
		for i := range state.Nodes {
			if state.Nodes[i].ID == nodeCfg.ID {
				state.Nodes[i].Secret = newSec
				break
			}
		}
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.pool.Remove(nodeCfg)
	// Confirm new secret immediately so Exit Node retires PrevNodeSecret cleanly
	updatedNode := nodeCfg
	updatedNode.Secret = newSec
	_, _ = s.pool.Get(updatedNode).Health(opCtx)

	s.auditLog(r, "node_rotate_secret", fmt.Sprintf("node_id=%s", nodeCfg.ID))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNodeProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var probeReq struct {
		IranIP string `json:"iran_ip"`
	}
	if err := decodeStrictJSON(r.Body, &probeReq); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	select {
	case s.probeSem <- struct{}{}:
		defer func() { <-s.probeSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "تست مسیر دیگری هم‌اکنون در حال اجراست؛ چند ثانیه صبر کنید"})
		return
	}

	st := s.store.Snapshot()
	targetNode, ok := st.FindNodeByID(st.ActiveNodeID)
	if !ok || !targetNode.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ابتدا نود خارج را با توکن جفت‌سازی متصل کنید"})
		return
	}

	wwActive := st.Tunnel.Deployed && st.Tunnel.Engine == "waterwall-ping" && st.Tunnel.DeployedNodeID == targetNode.ID
	var tunPing *netops.PingResult
	if wwActive {
		routeDev, targetIP, _, _ := activeTunnelProbeTarget(st.Tunnel)
		res := netops.PingProbeCtx(r.Context(), routeDev, targetIP, 5)
		tunPing = &res
	}

	pathMTU, recMTU := netops.DiscoverSafeMTUCtx(r.Context(), targetNode.IP)
	irPing := netops.PingProbeCtx(r.Context(), "", targetNode.IP, 5)
	iranIP := strings.TrimSpace(probeReq.IranIP)
	if !netops.ValidateIPv4(iranIP) {
		iranIP = st.Tunnel.IranIP
	}
	if !netops.ValidateIPv4(iranIP) {
		iranIP = netops.DetectPublicIP()
	}

	nc := s.pool.Get(targetNode)
	nodeProbe, nodeErr := nc.Probe(r.Context(), iranIP)
	nodeErrMsg := ""
	if nodeErr != nil {
		nodeErrMsg = nodeErr.Error()
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"waterwall_active": wwActive,
		"tunnel_ping":      tunPing,
		"iran_to_node":     irPing,
		"path_mtu":         pathMTU,
		"recommended_mtu":  recMTU,
		"node_to_iran":     nodeProbe,
		"node_error":       nodeErrMsg,
	})
}

func extractPort(listenAddr string) int {
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(portStr)
	return p
}

func (s *Server) handleTunnelDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Engine  string `json:"engine"`
		IranIP  string `json:"iran_ip"`
		TunMTU  int    `json:"tun_mtu"`
		WGPort  int    `json:"wg_port"`
		WGMTU   int    `json:"wg_mtu"`
		AWGPort int    `json:"awg_port"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	req.IranIP = strings.TrimSpace(req.IranIP)

	if req.TunMTU != 0 && (req.TunMTU < 1280 || req.TunMTU > 1420) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "MTU تانل باید بین 1280 تا 1420 باشد"})
		return
	}
	if req.WGMTU != 0 && (req.WGMTU < 1200 || req.WGMTU > 1340) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "MTU پلیرها (wg0) باید بین 1200 تا 1340 باشد"})
		return
	}
	if req.WGPort != 0 && !netops.ValidatePort(req.WGPort) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پورت وایرگارد نامعتبر است (1-65535)"})
		return
	}
	if req.IranIP != "" {
		ipParsed := net.ParseIP(req.IranIP)
		if !netops.ValidateIPv4(req.IranIP) || ipParsed == nil || ipParsed.IsLoopback() || ipParsed.IsUnspecified() || ipParsed.IsLinkLocalUnicast() || ipParsed.IsMulticast() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "آی‌پی عمومی سرور ایران نامعتبر یا محلی/لوپ‌بک است"})
			return
		}
	}

	s.watchdog.Pause()
	defer s.watchdog.Resume()
	s.deployMu.Lock()
	defer s.deployMu.Unlock()

	// Decouple 2-sided deploy + rollback from browser tab disconnect / 4G switch!
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 175*time.Second)
	defer cancel()

	st := s.store.Snapshot()
	targetNode, ok := st.FindNodeByID(st.ActiveNodeID)
	if !ok || !targetNode.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ابتدا نود خارج را متصل کنید"})
		return
	}
	prevNode, hasPrevNode := st.DeployedNode()

	engine := req.Engine
	if engine != "amneziawg" {
		engine = "waterwall-ping"
	}

	prevTun := st.Tunnel
	tun := st.Tunnel
	tun.Engine = engine
	if req.IranIP != "" {
		tun.IranIP = req.IranIP
	} else if tun.IranIP == "" {
		tun.IranIP = netops.DetectPublicIP()
	}
	if !netops.ValidateIPv4(tun.IranIP) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "آی‌پی عمومی معتبر سرور ایران را وارد کنید"})
		return
	}
	if tun.IranWAN == "" || !netops.InterfaceExists(tun.IranWAN) {
		tun.IranWAN = netops.DetectWANInterface()
	}
	tun.IranWANIP = netops.DetectWANLocalIP(tun.IranWAN)
	if !netops.ValidateIPv4(tun.IranWANIP) {
		tun.IranWANIP = tun.IranIP
	}

	if req.TunMTU > 0 {
		tun.TunMTU = req.TunMTU
	}
	if req.WGPort > 0 {
		tun.WGPort = req.WGPort
	}
	if req.WGMTU > 0 {
		tun.WGMTU = req.WGMTU
	}

	if tun.TunMTU < tun.WGMTU+80 {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("MTU تانل (%d) باید حداقل ۸۰ بایت بزرگ‌تر از MTU پلیرها (%d) باشد", tun.TunMTU, tun.WGMTU),
		})
		return
	}

	// Ensure tunnel/WG subnets don't collide with cloud VPC routes (prevents SSH lockout)
	ignoreDevs := map[string]bool{tun.WGDev: true, "ww0": true, "wgtun0": true, "awg0": true}
	if err := netops.CheckSubnetOverlap(ignoreDevs, tun.WGSubnet, "10.200.0.0/24", "10.201.0.0/24"); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	panelPort := extractPort(st.ListenAddr)
	if tun.WGPort == panelPort || tun.WGPort == targetNode.Port {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پورت وایرگارد با پورت پنل یا نود تداخل دارد"})
		return
	}

	if engine == "amneziawg" {
		if err := netops.CheckAmneziaInstalled(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پیش‌نیاز AmneziaWG روی سرور ایران آماده نیست: " + err.Error()})
			return
		}
		awgPort := req.AWGPort
		if awgPort == 0 {
			awgPort = 41523
		}
		if !netops.ValidatePort(awgPort) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پورت AmneziaWG نامعتبر است"})
			return
		}
		if awgPort == tun.WGPort || awgPort == targetNode.Port {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پورت AmneziaWG با پورت وایرگارد یا نود تداخل دارد"})
			return
		}
		awgParams, err := netops.GenerateAmneziaParams(awgPort)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tun.TunDev = "awg0"
		tun.RouteDev = "awg0"
		tun.AWG = awgParams
	} else {
		if err := netops.CheckWaterWallInstalled(s.wwDir); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "پیش‌نیاز WaterWall روی سرور ایران آماده نیست: " + err.Error()})
			return
		}
		innerPort := 51821
		for p := 51821; p <= 51835; p++ {
			if p != tun.WGPort && p != panelPort && p != targetNode.Port {
				innerPort = p
				break
			}
		}
		iwg, err := netops.GenerateInnerWGParams(innerPort, tun.TunMTU)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tun.TunDev = "ww0"
		tun.RouteDev = iwg.Dev
		tun.InnerWG = iwg
	}

	tun.Deployed = true
	tun.DeployedNodeID = targetNode.ID
	tun.DeployedNodeIP = targetNode.IP
	tun.DeployedAt = time.Now().Unix()

	// 1. Deploy on Exit Node first (client.Deploy strips IranPriv before sending)
	nc := s.pool.Get(targetNode)
	if _, err := nc.Deploy(opCtx, engine, tun, targetNode.IP); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "خطا در استقرار روی سرور خارج: " + err.Error()})
		return
	}

	// 2. Strip TurkeyPriv before saving on Iran
	iranSaveTun := tun
	iranSaveTun.AWG.TurkeyPriv = ""
	iranSaveTun.InnerWG.TurkeyPriv = ""
	if err := s.store.Update(func(state *config.State) error {
		state.Tunnel = iranSaveTun
		return nil
	}); err != nil {
		// Roll back or stop Exit Node with dedicated timeout so it isn't orphaned
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 55*time.Second)
		if prevTun.Deployed && hasPrevNode && prevNode.ID == targetNode.ID {
			_ = nc.Rollback(rbCtx)
		} else {
			_ = nc.Stop(rbCtx)
		}
		rbCancel()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "ذخیره وضعیت با خطا مواجه شد: " + err.Error()})
		return
	}

	// 3. Stop previous local engine & clean ALL old rules
	oldPorts := []int{prevTun.InnerWG.Port, prevTun.AWG.Port}
	if prevTun.WGPort != tun.WGPort {
		oldPorts = append(oldPorts, prevTun.WGPort)
	}
	netops.StopWaterWall(prevTun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(prevTun)
	netops.CleanupEngineRules("iran", prevTun.WGDev, prevTun.WGSubnet, prevTun.IranWAN, prevTun.DeployedNodeIP, oldPorts, prevTun.TunDev, prevTun.RouteDev, prevTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	var irErr error
	if engine == "amneziawg" {
		irErr = netops.DeployAmneziaWG(s.dataDir, "iran", iranSaveTun, targetNode.IP, tun.IranWAN)
	} else {
		irErr = netops.DeployWaterWall(s.wwDir, s.dataDir, "iran", iranSaveTun, tun.IranWANIP, targetNode.IP, tun.IranWAN)
	}
	if irErr != nil {
		failPorts := []int{iranSaveTun.InnerWG.Port, iranSaveTun.AWG.Port}
		netops.StopWaterWall(iranSaveTun.InnerWG.Dev)
		netops.StopAmneziaWGForTunnel(iranSaveTun)
		netops.CleanupEngineRules("iran", iranSaveTun.WGDev, iranSaveTun.WGSubnet, tun.IranWAN, targetNode.IP, failPorts, iranSaveTun.TunDev, iranSaveTun.RouteDev, iranSaveTun.InnerWG.Dev, "ww0", "wgtun0", "awg0")
		_ = s.store.Update(func(state *config.State) error {
			state.Tunnel = prevTun
			return nil
		})
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 55*time.Second)
		if prevTun.Deployed && hasPrevNode {
			log.Printf("[Deploy] Iran failed (%v); rolling back Exit Node & Iran to %s...", irErr, prevTun.Engine)
			if prevNode.ID == targetNode.ID {
				// Use Exit Node's local /agent/rollback (works without TurkeyPriv on Master!)
				_ = nc.Rollback(rbCtx)
			} else {
				// Stop failed new node; previous node is still running!
				_ = nc.Stop(rbCtx)
			}
			if prevTun.Engine == "amneziawg" {
				_ = netops.DeployAmneziaWG(s.dataDir, "iran", prevTun, prevNode.IP, tun.IranWAN)
			} else {
				_ = netops.DeployWaterWall(s.wwDir, s.dataDir, "iran", prevTun, tun.IranWANIP, prevNode.IP, tun.IranWAN)
			}
			_ = s.syncKernelWG()
		} else {
			// First deploy failed on Iran: stop Turkey so it doesn't stay orphaned with ICMP DROP!
			_ = nc.Stop(rbCtx)
		}
		rbCancel()
		s.invalidateStatsCache()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در استقرار روی سرور ایران (بازگشت به حالت قبل انجام شد): " + irErr.Error()})
		return
	}

	// 4. If migrating from a DIFFERENT previous Exit Node, cleanly stop the old node's tunnel
	var migrationWarn string
	if prevTun.Deployed && hasPrevNode && prevNode.ID != targetNode.ID {
		if stopErr := s.pool.Get(prevNode).Stop(opCtx); stopErr != nil {
			migrationWarn = "تانل جدید فعال شد، اما خاموش کردن نود قبلی ناموفق بود: " + stopErr.Error()
		}
	}

	// 5. Sync wg0 + forwarding + split lock (if WGPort changed and failed, revert WGPort & re-sync!)
	if err := s.syncKernelWG(); err != nil {
		if prevTun.WGPort != 0 && prevTun.WGPort != tun.WGPort {
			_ = s.store.Update(func(state *config.State) error {
				state.Tunnel.WGPort = prevTun.WGPort
				return nil
			})
			_ = s.syncKernelWG()
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "تانل ساخته شد ولی راه‌اندازی wg0 خطا داد: " + err.Error()})
		return
	}

	s.invalidateStatsCache()
	s.watchdog.ResetState()
	time.Sleep(1500 * time.Millisecond)
	routeDev, targetIP, _, _ := activeTunnelProbeTarget(iranSaveTun)
	verifyPing := netops.PingProbeCtx(opCtx, routeDev, targetIP, 4)

	s.auditLog(r, "tunnel_deploy", fmt.Sprintf("engine=%s node=%s ping=%dms", engine, targetNode.IP, verifyPing.AvgRTT))
	s.watchdog.RefreshNodeHealthNow(opCtx)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":          true,
		"engine":      engine,
		"tun_dev":     tun.TunDev,
		"route_dev":   tun.RouteDev,
		"verify_ping": verifyPing,
		"warning":     migrationWarn,
	})
}

func (s *Server) handleTunnelRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.watchdog.Pause()
	defer s.watchdog.Resume()
	s.deployMu.Lock()
	defer s.deployMu.Unlock()

	opCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 75*time.Second)
	defer cancel()

	st := s.store.Snapshot()
	if !st.Tunnel.Deployed {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "تانلی مستقر نشده است"})
		return
	}
	depNode, hasNode := st.DeployedNode()
	if hasNode && depNode.Enabled {
		if err := s.pool.Get(depNode).Restart(opCtx); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "خطا در ریستارت سرور خارج: " + err.Error()})
			return
		}
	}
	peerIP := st.Tunnel.DeployedNodeIP
	if peerIP == "" && hasNode {
		peerIP = depNode.IP
	}
	wanIF := st.Tunnel.IranWAN
	if wanIF == "" || !netops.InterfaceExists(wanIF) {
		wanIF = netops.DetectWANInterface()
	}
	localSrcIP := netops.DetectWANLocalIP(wanIF)
	if !netops.ValidateIPv4(localSrcIP) {
		localSrcIP = st.Tunnel.IranWANIP
	}
	var err error
	if st.Tunnel.Engine == "amneziawg" {
		err = netops.DeployAmneziaWG(s.dataDir, "iran", st.Tunnel, peerIP, wanIF)
	} else {
		err = netops.DeployWaterWall(s.wwDir, s.dataDir, "iran", st.Tunnel, localSrcIP, peerIP, wanIF)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if wanIF != st.Tunnel.IranWAN || (localSrcIP != "" && localSrcIP != st.Tunnel.IranWANIP) {
		_ = s.store.Update(func(state *config.State) error {
			state.Tunnel.IranWAN = wanIF
			if localSrcIP != "" {
				state.Tunnel.IranWANIP = localSrcIP
			}
			return nil
		})
	}
	s.syncMu.Lock()
	fresh := s.store.Snapshot()
	routeDev, _, _, _ := activeTunnelProbeTarget(fresh.Tunnel)
	netops.ApplyWGForwardingRules(fresh.Tunnel.WGDev, routeDev, fresh.Tunnel.WGPort, fresh.SplitLock, fresh.GameSubnets)
	s.syncMu.Unlock()
	s.invalidateStatsCache()
	s.watchdog.ResetState()
	s.auditLog(r, "tunnel_restart", fmt.Sprintf("engine=%s", st.Tunnel.Engine))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTunnelStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	s.watchdog.Pause()
	defer s.watchdog.Resume()
	s.deployMu.Lock()
	defer s.deployMu.Unlock()

	opCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 40*time.Second)
	defer cancel()

	st := s.store.Snapshot()
	var stopWarn string
	if depNode, ok := st.DeployedNode(); ok && depNode.Enabled {
		if err := s.pool.Get(depNode).Stop(opCtx); err != nil {
			stopWarn = "تانل ایران متوقف شد، اما توقف نود خارج ناموفق بود: " + err.Error()
		}
	}
	tun := st.Tunnel
	oldPorts := []int{tun.InnerWG.Port, tun.AWG.Port}
	// Stop wg0 BEFORE removing PBR Kill-Switch so no player traffic can leak to main table!
	netops.StopWGInterface(tun.WGDev)
	netops.StopWaterWall(tun.InnerWG.Dev)
	netops.StopAmneziaWGForTunnel(tun)
	netops.CleanupEngineRules("iran", tun.WGDev, tun.WGSubnet, tun.IranWAN, tun.DeployedNodeIP, oldPorts, tun.TunDev, tun.RouteDev, tun.InnerWG.Dev, "ww0", "wgtun0", "awg0")

	_ = s.store.Update(func(state *config.State) error {
		state.Tunnel.Deployed = false
		state.Tunnel.DeployedNodeID = ""
		state.Tunnel.DeployedNodeIP = ""
		return nil
	})
	s.invalidateStatsCache()
	s.watchdog.ResetState()
	s.auditLog(r, "tunnel_stop", "")
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "warning": stopWarn})
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method == http.MethodGet {
		st := s.store.Snapshot()
		var dump map[string]netops.WGPeerDump
		if st.Tunnel.Deployed && len(st.Peers) > 0 {
			dump = netops.ReadWGDumpCached(st.Tunnel.WGDev)
		}
		now := time.Now().Unix()
		qID := strings.TrimSpace(r.URL.Query().Get("id"))
		qName := strings.TrimSpace(r.URL.Query().Get("name"))

		type peerView struct {
			config.Peer
			Online bool    `json:"online"`
			UsedGB float64 `json:"used_gb"`
		}
		initCap := len(st.Peers)
		if qID != "" || qName != "" {
			initCap = 1
		}
		out := make([]peerView, 0, initCap)
		for _, p := range st.Peers {
			if qID != "" && p.ID != qID {
				continue
			}
			if qName != "" && !strings.EqualFold(p.Name, qName) {
				continue
			}
			hs := p.LastHandshake
			rx, tx := p.TotalRX, p.TotalTX
			if p.Enabled {
				if d, ok := dump[p.PublicKey]; ok {
					if d.LatestHandshake > hs {
						hs = d.LatestHandshake
					}
					if d.RXBytes >= p.LastKernelRX {
						rx += d.RXBytes - p.LastKernelRX
					} else {
						rx += d.RXBytes
					}
					if d.TXBytes >= p.LastKernelTX {
						tx += d.TXBytes - p.LastKernelTX
					} else {
						tx += d.TXBytes
					}
				}
			}
			p.PrivateKey = ""
			p.PresharedKey = ""
			p.LastHandshake = hs
			out = append(out, peerView{
				Peer:   p,
				Online: p.Enabled && hs > 0 && (now-hs) < 180,
				UsedGB: float64(rx+tx) / (1024 * 1024 * 1024),
			})
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"peers": out})
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
		return
	}

	var req struct {
		Name           string  `json:"name"`
		LimitGB        float64 `json:"limit_gb"`
		ExpireDays     int     `json:"expire_days"`
		UseGameSubnets bool    `json:"use_game_subnets"`
		CustomAllowed  string  `json:"allowed_ips"`
		BlockIPv6      bool    `json:"block_ipv6"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if !netops.ValidatePeerName(req.Name) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "نام پلیر باید ۲ تا ۳۲ کاراکتر (شروع با حرف یا عدد انگلیسی) باشد"})
		return
	}
	if math.IsNaN(req.LimitGB) || math.IsInf(req.LimitGB, 0) || req.LimitGB < 0 || req.LimitGB > MaxPeerLimitGB || req.ExpireDays < 0 || req.ExpireDays > 3650 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "سقف حجم (0-100000 GB) یا تعداد روز اعتبار (0-3650) نامعتبر است"})
		return
	}

	priv, pub, err := netops.GenerateWGKeypair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	psk, _ := netops.GenerateWGPSK()

	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()

	var created config.Peer
	err = s.store.Update(func(st *config.State) error {
		for _, p := range st.Peers {
			if strings.EqualFold(p.Name, req.Name) {
				return fmt.Errorf("پلیری با نام '%s' قبلاً ثبت شده است", req.Name)
			}
		}
		ip, err := netops.AllocateNextPeerIP(st.Tunnel.WGSubnet, st.Tunnel.WGServerIP, st.Peers)
		if err != nil {
			return err
		}

		// Store compact "@game" marker for split-tunnel peers (resolved dynamically at config render -> ~10x smaller state.json!)
		var allowed string
		if req.UseGameSubnets {
			allowed = "@game"
		} else {
			var aErr error
			allowed, aErr = netops.ValidateAllowedIPsList(strings.TrimSpace(req.CustomAllowed))
			if aErr != nil {
				return aErr
			}
		}
		blockV6 := req.BlockIPv6 && allowed == "0.0.0.0/0"

		var exp int64
		if req.ExpireDays > 0 {
			exp = time.Now().AddDate(0, 0, req.ExpireDays).Unix()
		}
		created = config.Peer{
			ID:           config.RandomHex(8),
			Name:         req.Name,
			IP:           ip,
			PrivateKey:   priv,
			PublicKey:    pub,
			PresharedKey: psk,
			AllowedIPs:   allowed,
			BlockIPv6:    blockV6,
			Enabled:      true,
			LimitGB:      req.LimitGB,
			ExpiresAt:    exp,
			CreatedAt:    time.Now().Unix(),
		}
		st.Peers = append(st.Peers, created)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if err := s.syncKernelWGPeersOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			next := make([]config.Peer, 0, len(st.Peers))
			for _, p := range st.Peers {
				if p.ID != created.ID {
					next = append(next, p)
				}
			}
			st.Peers = next
			return nil
		})
		s.restoreWGConfFromState()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در اعمال اکانت روی وایرگارد (بازگردانی شد): " + err.Error()})
		return
	}

	s.auditLog(r, "peer_create", fmt.Sprintf("name=%s ip=%s", created.Name, created.IP))
	created.PrivateKey = ""
	created.PresharedKey = ""
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "peer": created})
}

func (s *Server) handlePeerUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID             string   `json:"id"`
		LimitGB        *float64 `json:"limit_gb"`
		ExtendDays     *int     `json:"extend_days"`
		ClearExpiry    bool     `json:"clear_expiry"`
		ResetUsage     bool     `json:"reset_usage"`
		AllowedIPs     *string  `json:"allowed_ips"`
		UseGameSubnets bool     `json:"use_game_subnets"`
		BlockIPv6      *bool    `json:"block_ipv6"`
		Enable         *bool    `json:"enable"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if req.LimitGB != nil && (math.IsNaN(*req.LimitGB) || math.IsInf(*req.LimitGB, 0) || *req.LimitGB < 0 || *req.LimitGB > MaxPeerLimitGB) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "سقف حجم نامعتبر است (0-100000 GB)"})
		return
	}
	if req.ExtendDays != nil && (*req.ExtendDays < 0 || *req.ExtendDays > 3650) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "تعداد روز تمدید نامعتبر است (0-3650)"})
		return
	}

	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	stSnap := s.store.Snapshot()
	var dump map[string]netops.WGPeerDump
	if stSnap.Tunnel.Deployed {
		dump = netops.ReadWGDump(stSnap.Tunnel.WGDev)
	}

	var prevPeer config.Peer
	err := s.store.Update(func(st *config.State) error {
		idx := -1
		for i := range st.Peers {
			if st.Peers[i].ID == req.ID {
				idx = i
				break
			}
		}
		if idx == -1 {
			return errPeerNotFound
		}
		p := &st.Peers[idx]
		prevPeer = *p
		wasEnabled := p.Enabled

		liveTotal := p.TotalRX + p.TotalTX
		if p.Enabled && !req.ResetUsage {
			if d, ok := dump[p.PublicKey]; ok {
				if d.RXBytes >= p.LastKernelRX {
					liveTotal += d.RXBytes - p.LastKernelRX
				} else {
					liveTotal += d.RXBytes
				}
				if d.TXBytes >= p.LastKernelTX {
					liveTotal += d.TXBytes - p.LastKernelTX
				} else {
					liveTotal += d.TXBytes
				}
			}
		}

		quotaRaised := false
		if req.LimitGB != nil {
			newLim := *req.LimitGB
			if newLim == 0 || liveTotal < limitGBToBytes(newLim) {
				quotaRaised = true
			}
			p.LimitGB = newLim
		}

		expiryRenewed := false
		if req.ClearExpiry {
			p.ExpiresAt = 0
			expiryRenewed = true
		} else if req.ExtendDays != nil && *req.ExtendDays > 0 {
			base := time.Now()
			if p.ExpiresAt > base.Unix() {
				base = time.Unix(p.ExpiresAt, 0)
			}
			p.ExpiresAt = base.AddDate(0, 0, *req.ExtendDays).Unix()
			expiryRenewed = true
		}

		if req.ResetUsage {
			p.TotalRX = 0
			p.TotalTX = 0
			if d, ok := dump[p.PublicKey]; ok && p.Enabled {
				p.LastKernelRX = d.RXBytes
				p.LastKernelTX = d.TXBytes
			} else {
				p.LastKernelRX = 0
				p.LastKernelTX = 0
			}
		}

		if req.UseGameSubnets {
			p.AllowedIPs = "@game"
		} else if req.AllowedIPs != nil {
			valid, vErr := netops.ValidateAllowedIPsList(*req.AllowedIPs)
			if vErr != nil {
				return vErr
			}
			p.AllowedIPs = valid
		}
		if req.BlockIPv6 != nil {
			p.BlockIPv6 = *req.BlockIPv6 && p.AllowedIPs == "0.0.0.0/0"
		} else if p.AllowedIPs != "0.0.0.0/0" {
			p.BlockIPv6 = false
		}

		if req.ResetUsage {
			liveTotal = 0
		}
		now := time.Now().Unix()
		notExpired := p.ExpiresAt == 0 || now < p.ExpiresAt
		underQuota := p.LimitGB == 0 || liveTotal < limitGBToBytes(p.LimitGB)

		if req.Enable != nil {
			if *req.Enable && (!notExpired || !underQuota) {
				return fmt.Errorf("اکانت منقضی شده یا حجم آن تمام شده است؛ ابتدا تمدید یا ریست حجم کنید")
			}
			if !*req.Enable && p.Enabled {
				if d, ok := dump[p.PublicKey]; ok {
					if d.RXBytes >= p.LastKernelRX {
						p.TotalRX += d.RXBytes - p.LastKernelRX
					} else {
						p.TotalRX += d.RXBytes
					}
					if d.TXBytes >= p.LastKernelTX {
						p.TotalTX += d.TXBytes - p.LastKernelTX
					} else {
						p.TotalTX += d.TXBytes
					}
				}
				p.LastKernelRX = 0
				p.LastKernelTX = 0
			}
			p.Enabled = *req.Enable
			if p.Enabled {
				p.DisabledReason = ""
				p.DisabledAt = 0
				if !wasEnabled {
					p.LastKernelRX = 0
					p.LastKernelTX = 0
				}
			} else {
				p.DisabledReason = "manual"
				p.DisabledAt = now
			}
		} else if p.DisabledReason != "manual" && (req.ResetUsage || expiryRenewed || (quotaRaised && p.DisabledReason == "quota_exceeded")) {
			if notExpired && underQuota {
				p.Enabled = true
				p.DisabledReason = ""
				p.DisabledAt = 0
				if !wasEnabled {
					p.LastKernelRX = 0
					p.LastKernelTX = 0
				}
			}
		}
		return nil
	})

	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errPeerNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}

	if err := s.syncKernelWGPeersOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			for i := range st.Peers {
				if st.Peers[i].ID == req.ID {
					st.Peers[i] = prevPeer
					break
				}
			}
			return nil
		})
		s.restoreWGConfFromState()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در اعمال تغییرات روی وایرگارد (بازگردانی شد): " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handlePeerRotateKeys flushes live usage before rotating keys and rolls back if wg syncconf fails.
func (s *Server) handlePeerRotateKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	priv, pub, err := netops.GenerateWGKeypair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	psk, _ := netops.GenerateWGPSK()

	s.quotaMu.Lock()
	stSnap := s.store.Snapshot()
	var dump map[string]netops.WGPeerDump
	if stSnap.Tunnel.Deployed {
		dump = netops.ReadWGDump(stSnap.Tunnel.WGDev)
	}

	var prevPeer config.Peer
	err = s.store.Update(func(st *config.State) error {
		for i := range st.Peers {
			if st.Peers[i].ID == req.ID {
				p := &st.Peers[i]
				prevPeer = *p
				if p.Enabled {
					if d, ok := dump[p.PublicKey]; ok {
						if d.RXBytes >= p.LastKernelRX {
							p.TotalRX += d.RXBytes - p.LastKernelRX
						} else {
							p.TotalRX += d.RXBytes
						}
						if d.TXBytes >= p.LastKernelTX {
							p.TotalTX += d.TXBytes - p.LastKernelTX
						} else {
							p.TotalTX += d.TXBytes
						}
					}
				}
				p.PrivateKey = priv
				p.PublicKey = pub
				p.PresharedKey = psk
				p.LastKernelRX = 0
				p.LastKernelTX = 0
				p.LastHandshake = 0
				return nil
			}
		}
		return errPeerNotFound
	})
	if err != nil {
		s.quotaMu.Unlock()
		code := http.StatusBadRequest
		if errors.Is(err, errPeerNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if err := s.syncKernelWGPeersOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			for i := range st.Peers {
				if st.Peers[i].ID == req.ID {
					st.Peers[i] = prevPeer
					break
				}
			}
			return nil
		})
		s.restoreWGConfFromState()
		s.quotaMu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "چرخش کلید در کرنل ناموفق بود (بازگردانی شد): " + err.Error()})
		return
	}
	s.quotaMu.Unlock()
	s.auditLog(r, "peer_rotate_keys", fmt.Sprintf("peer_id=%s", req.ID))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePeerToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}

	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	stSnap := s.store.Snapshot()
	var dump map[string]netops.WGPeerDump
	if stSnap.Tunnel.Deployed {
		dump = netops.ReadWGDump(stSnap.Tunnel.WGDev)
	}
	now := time.Now().Unix()

	var prevPeer config.Peer
	err := s.store.Update(func(st *config.State) error {
		for i := range st.Peers {
			if st.Peers[i].ID == req.ID {
				p := &st.Peers[i]
				prevPeer = *p
				if p.Enabled {
					if d, ok := dump[p.PublicKey]; ok {
						if d.RXBytes >= p.LastKernelRX {
							p.TotalRX += d.RXBytes - p.LastKernelRX
						} else {
							p.TotalRX += d.RXBytes
						}
						if d.TXBytes >= p.LastKernelTX {
							p.TotalTX += d.TXBytes - p.LastKernelTX
						} else {
							p.TotalTX += d.TXBytes
						}
					}
					p.Enabled = false
					p.DisabledReason = "manual"
					p.DisabledAt = now
					p.LastKernelRX = 0
					p.LastKernelTX = 0
				} else {
					if p.ExpiresAt > 0 && now >= p.ExpiresAt {
						return fmt.Errorf("این اکانت منقضی شده است؛ از دکمه «تمدید/ویرایش» تاریخ اعتبار را تمدید کنید")
					}
					if p.LimitGB > 0 && (p.TotalRX+p.TotalTX) >= limitGBToBytes(p.LimitGB) {
						return fmt.Errorf("حجم این اکانت تمام شده است؛ از دکمه «تمدید/ویرایش» حجم را افزایش یا ریست کنید")
					}
					p.Enabled = true
					p.DisabledReason = ""
					p.DisabledAt = 0
					p.LastKernelRX = 0
					p.LastKernelTX = 0
				}
				return nil
			}
		}
		return errPeerNotFound
	})

	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errPeerNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if err := s.syncKernelWGPeersOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			for i := range st.Peers {
				if st.Peers[i].ID == req.ID {
					st.Peers[i] = prevPeer
					break
				}
			}
			return nil
		})
		s.restoreWGConfFromState()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در تغییر وضعیت روی وایرگارد (بازگردانی شد): " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePeerDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}

	s.quotaMu.Lock()
	var deleted *config.Peer
	err := s.store.Update(func(st *config.State) error {
		next := make([]config.Peer, 0, len(st.Peers))
		for _, p := range st.Peers {
			if p.ID == req.ID {
				cp := p
				deleted = &cp
				continue
			}
			next = append(next, p)
		}
		st.Peers = next
		return nil
	})
	if err != nil {
		s.quotaMu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if deleted == nil {
		s.quotaMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found"})
		return
	}
	if err := s.syncKernelWGPeersOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			st.Peers = append(st.Peers, *deleted)
			return nil
		})
		s.restoreWGConfFromState()
		s.quotaMu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "حذف از کرنل وایرگارد ناموفق بود: " + err.Error()})
		return
	}
	s.quotaMu.Unlock()
	s.auditLog(r, "peer_delete", fmt.Sprintf("name=%s ip=%s", deleted.Name, deleted.IP))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) findPeerAndRender(id string) (config.Peer, string, error) {
	st := s.store.Snapshot()
	for _, p := range st.Peers {
		if p.ID == id {
			s.syncMu.Lock()
			_, srvPub, err := netops.EnsureWGServerKeys(st.Tunnel.WGDev)
			s.syncMu.Unlock()
			if err != nil {
				return p, "", err
			}
			conf, cErr := netops.RenderClientConfig(st.Tunnel, srvPub, p, st.GameSubnets)
			return p, conf, cErr
		}
	}
	return config.Peer{}, "", errPeerNotFound
}

func (s *Server) handlePeerConfig(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	id := r.URL.Query().Get("id")
	p, conf, err := s.findPeerAndRender(id)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errPeerNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, p.Name))
		_, _ = w.Write([]byte(conf))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"name":    p.Name,
		"enabled": p.Enabled,
		"config":  conf,
	})
}

func (s *Server) handlePeerQR(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	id := r.URL.Query().Get("id")
	p, conf, err := s.findPeerAndRender(id)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errPeerNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	var svg string
	var qErr error
	select {
	case s.qrSem <- struct{}{}:
		svg, qErr = netops.GenerateQRSVG(conf)
		<-s.qrSem
	default:
		qErr = errors.New("تولید QR موقتاً شلوغ است؛ از دکمه کپی یا دانلود .conf استفاده کنید")
	}
	qrErrMsg := ""
	if qErr != nil {
		qrErrMsg = qErr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"name":     p.Name,
		"enabled":  p.Enabled,
		"svg":      svg,
		"qr_error": qrErrMsg,
		"config":   conf,
	})
}

func (s *Server) handleIPSet(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	st := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"split_lock":      st.SplitLock,
		"subnets":         st.GameSubnets,
		"allowed_ips_csv": strings.Join(st.GameSubnets, ", "),
		"blocked_packets": netops.BlockedPacketCount(),
	})
}

func (s *Server) handleIPSetToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var enabled bool
	if err := s.store.Update(func(st *config.State) error {
		if !st.SplitLock && len(st.GameSubnets) == 0 {
			return fmt.Errorf("لیست رنج‌های مجاز بازی خالی است؛ ابتدا حداقل یک رنج اضافه کنید تا ترافیک کل پلیرها مسدود نشود")
		}
		st.SplitLock = !st.SplitLock
		enabled = st.SplitLock
		return nil
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.syncKernelSplitLock(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			st.SplitLock = !enabled
			return nil
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در اعمال قفل ipset در کرنل (بازگردانی شد): " + err.Error()})
		return
	}
	s.invalidateStatsCache()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "split_lock": enabled})
}

func (s *Server) handleIPSetAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Subnets []string `json:"subnets"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}

	added := 0
	var prevSubnets []string
	err := s.store.Update(func(st *config.State) error {
		prevSubnets = append([]string(nil), st.GameSubnets...)
		exists := make(map[string]bool)
		for _, c := range st.GameSubnets {
			exists[c] = true
		}
		for _, raw := range req.Subnets {
			cidr, err := netops.NormalizeCIDR(raw)
			if err != nil {
				return fmt.Errorf("رنج نامعتبر '%s': %w", raw, err)
			}
			if !exists[cidr] {
				if len(st.GameSubnets) >= 4096 {
					return fmt.Errorf("حداکثر ۴۰۹۶ رنج آی‌پی مجاز است")
				}
				st.GameSubnets = append(st.GameSubnets, cidr)
				exists[cidr] = true
				added++
			}
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.syncKernelIPSetOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			st.GameSubnets = prevSubnets
			return nil
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "همگام‌سازی ipset ناموفق بود (بازگردانی شد): " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "added": added})
}

func (s *Server) handleIPSetRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Subnet string `json:"subnet"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var prevSubnets []string
	if err := s.store.Update(func(st *config.State) error {
		prevSubnets = append([]string(nil), st.GameSubnets...)
		next := make([]string, 0, len(st.GameSubnets))
		for _, c := range st.GameSubnets {
			if c != req.Subnet {
				next = append(next, c)
			}
		}
		if st.SplitLock && len(next) == 0 {
			return fmt.Errorf("تا زمانی که قفل گیم فعال است نمی‌توان آخرین رنج مجاز را حذف کرد")
		}
		st.GameSubnets = next
		return nil
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.syncKernelIPSetOnly(); err != nil {
		_ = s.store.Update(func(st *config.State) error {
			st.GameSubnets = prevSubnets
			return nil
		})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "همگام‌سازی ipset ناموفق بود (بازگردانی شد): " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleIPSetDiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		PlayerIP string `json:"player_ip"`
		Duration int    `json:"duration"`
		UDPOnly  bool   `json:"udp_only"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	playerIP := strings.TrimSpace(req.PlayerIP)
	st := s.store.Snapshot()
	if !netops.ValidateIPv4(playerIP) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "آی‌پی پلیر نامعتبر است"})
		return
	}
	if _, wgNet, pErr := net.ParseCIDR(st.Tunnel.WGSubnet); pErr == nil && !wgNet.Contains(net.ParseIP(playerIP)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("آی‌پی پلیر باید داخل زیرشبکه وایرگارد (%s) باشد", st.Tunnel.WGSubnet)})
		return
	}

	select {
	case s.discoverSem <- struct{}{}:
		defer func() { <-s.discoverSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "اسکن زنده دیگری در حال اجراست؛ تا پایان آن صبر کنید"})
		return
	}

	subnets, err := netops.DiscoverSubnetsFromConntrack(r.Context(), playerIP, req.Duration, req.UDPOnly, st.Tunnel.IranIP, st.Tunnel.DeployedNodeIP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "subnets": subnets})
}

func (s *Server) handleWatchdogSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		config.WatchdogConfig
		ClearTGToken bool `json:"clear_tg_token"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	cfg := req.WatchdogConfig
	cfg.ServerLabel = netops.SanitizeSingleLine(cfg.ServerLabel, 64)
	if cfg.IntervalSec < 5 {
		cfg.IntervalSec = 15
	}
	if cfg.LossWarnPct < 1 || cfg.LossWarnPct >= 100 {
		cfg.LossWarnPct = 10
	}
	if cfg.LossCritPct <= cfg.LossWarnPct || cfg.LossCritPct > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "آستانه بحرانی Loss باید بزرگ‌تر از آستانه هشدار و حداکثر ۱۰۰ باشد"})
		return
	}
	if cfg.RTTWarnMs < 10 {
		cfg.RTTWarnMs = 150
	}
	if cfg.FailThreshold < 1 {
		cfg.FailThreshold = 3
	}
	if cfg.RestartCooldown < 30 {
		cfg.RestartCooldown = 120
	}
	validBase, bErr := netops.ValidateTelegramBaseURL(cfg.TGAPIBase)
	if bErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": bErr.Error()})
		return
	}
	cfg.TGAPIBase = validBase

	err := s.store.Update(func(st *config.State) error {
		cfg.TGBotToken = strings.TrimSpace(cfg.TGBotToken)
		cfg.TGChatID = strings.TrimSpace(cfg.TGChatID)
		if req.ClearTGToken {
			cfg.TGBotToken = ""
			cfg.TGEnabled = false
		} else if cfg.TGBotToken == "" {
			cfg.TGBotToken = st.Watchdog.TGBotToken
		}
		if cfg.TGEnabled {
			if !netops.ValidateBotToken(cfg.TGBotToken) {
				return fmt.Errorf("فرمت Bot Token معتبر نیست")
			}
			if !netops.ValidateChatID(cfg.TGChatID) {
				return fmt.Errorf("فرمت عددی Chat ID معتبر نیست")
			}
		}
		st.Watchdog = cfg
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.watchdog.Wake()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if err := s.watchdog.SendTestAlert(r.Context(), "🧪 تست موفق هشدار تلگرام از پنل وب <b>ww-game-panel v3.6</b>!"); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": netops.SanitizeSecrets(err.Error())})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	ip := s.clientIPOf(r)
	if !s.acquireLoginSlot(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "تعداد تلاش ناموفق زیاد است؛ ۲ دقیقه صبر کنید"})
		return
	}

	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		s.releaseLoginSlot(ip, true)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if utf8.RuneCountInString(req.NewPassword) < 8 || len(req.NewPassword) > 256 {
		s.releaseLoginSlotNoReset(ip)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رمز عبور جدید باید حداقل ۸ کاراکتر و حداکثر ۲۵۶ بایت باشد"})
		return
	}

	snap := s.store.Snapshot()
	if !config.VerifyPassword(snap.PasswordHash, req.CurrentPassword) {
		s.releaseLoginSlot(ip, true)
		s.auditLog(r, "password_change_failed", "invalid_current_password")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رمز عبور فعلی اشتباه است"})
		return
	}
	s.releaseLoginSlot(ip, false)
	newHash := config.HashPassword(req.NewPassword)

	err := s.store.Update(func(st *config.State) error {
		if st.PasswordHash != snap.PasswordHash {
			return fmt.Errorf("رمز عبور همزمان تغییر کرده است؛ دوباره تلاش کنید")
		}
		st.PasswordHash = newHash
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}

	_ = os.Remove(filepath.Join(s.dataDir, ".initial_credentials"))
	s.revokeAllSessions()
	http.SetCookie(w, &http.Cookie{
		Name:     "wwg_session",
		Value:    "",
		Path:     s.cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
	})
	s.auditLog(r, "password_changed", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "relogin": true})
}

func (s *Server) revokeAllSessions() {
	s.sessMu.Lock()
	s.sessions = make(map[string]sessionInfo)
	s.sessMu.Unlock()
}

func (s *Server) handleGetAPIKey(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"api_key": s.store.APIKey()})
}

func (s *Server) handleRotateAPIKey(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	newKey := "wwg_api_" + config.RandomHex(24)
	if err := s.store.Update(func(st *config.State) error {
		st.APIKey = newKey
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.auditLog(r, "apikey_rotated", "")
	writeJSON(w, http.StatusOK, map[string]string{"api_key": newKey})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	st := s.store.Snapshot()
	_, _, svc, innerSvc := activeTunnelProbeTarget(st.Tunnel)
	extra := filepath.Join(s.wwDir, "log", "core.log")
	if st.Tunnel.Engine == "amneziawg" {
		extra = ""
	}
	irTunnel := netops.ReadServiceLogs(svc, extra, 50)
	if innerSvc != "" {
		irTunnel += "\n--- Inner Encrypted WG (" + innerSvc + ") ---\n" + netops.ReadServiceLogs(innerSvc, "", 30)
	}
	irPanel := netops.ReadServiceLogs("ww-game-panel.service", "", 50)
	irWG := netops.ReadServiceLogs("wg-quick@"+st.Tunnel.WGDev, "", 40)

	nodeLogs := map[string]string{"tunnel": "(نود خارج متصل نیست)", "agent": ""}
	if depNode, ok := st.DeployedNode(); ok && depNode.Enabled {
		if nl, err := s.pool.Get(depNode).Logs(r.Context()); err == nil {
			nodeLogs = nl
		} else {
			nodeLogs["tunnel"] = "خطا در دریافت لاگ از نود خارج: " + netops.SanitizeSecrets(err.Error())
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"iran_tunnel": netops.SanitizeSecrets(irTunnel),
		"iran_panel":  netops.SanitizeSecrets(irPanel),
		"iran_wg":     netops.SanitizeSecrets(irWG),
		"node_tunnel": netops.SanitizeSecrets(nodeLogs["tunnel"]),
		"node_agent":  netops.SanitizeSecrets(nodeLogs["agent"]),
	})
}

type BackupPayload struct {
	Version    string       `json:"version"`
	ExportedAt int64        `json:"exported_at"`
	State      config.State `json:"state"`
	WGPrivKey  string       `json:"wg_server_priv"`
	WGPubKey   string       `json:"wg_server_pub"`
}

type BackupEnvelope struct {
	Version    string          `json:"version"`
	Encrypted  bool            `json:"encrypted,omitempty"`
	Salt       string          `json:"salt,omitempty"`
	Nonce      string          `json:"nonce,omitempty"`
	Ciphertext string          `json:"ciphertext,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	Checksum   string          `json:"checksum,omitempty"`

	// Legacy v2.x fields
	ExportedAt int64         `json:"exported_at,omitempty"`
	State      *config.State `json:"state,omitempty"`
	WGPrivKey  string        `json:"wg_server_priv,omitempty"`
	WGPubKey   string        `json:"wg_server_pub,omitempty"`
}

// handleBackup requires POST (CSRF-protected) with optional UTF-8 JSON {"passphrase":"..."}.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if len(req.Passphrase) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رمز بکاپ نباید بیش از ۲۵۶ بایت باشد"})
		return
	}
	passphrase := req.Passphrase

	st := s.store.Snapshot()
	priv, pub, hasKeys := netops.ReadWGServerKeysIfExist(st.Tunnel.WGDev)
	if !hasKeys && (st.Tunnel.Deployed || len(st.Peers) > 0) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("کلید خصوصی سرور وایرگارد (%s_server.key) روی دیسک یافت نشد؛ بکاپ ناقص تولید نشد", st.Tunnel.WGDev),
		})
		return
	}

	payload := BackupPayload{
		Version:    "3.6",
		ExportedAt: time.Now().Unix(),
		State:      st,
		WGPrivKey:  priv,
		WGPubKey:   pub,
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	var env BackupEnvelope
	if passphrase != "" {
		if len([]rune(passphrase)) < 6 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رمز رمزنگاری بکاپ باید حداقل ۶ کاراکتر باشد"})
			return
		}
		salt, nonce, ct, eErr := config.EncryptAESGCM(rawPayload, passphrase)
		if eErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": eErr.Error()})
			return
		}
		env = BackupEnvelope{
			Version:    "3.6",
			Encrypted:  true,
			Salt:       salt,
			Nonce:      nonce,
			Ciphertext: ct,
		}
	} else {
		sum := sha256.Sum256(rawPayload)
		env = BackupEnvelope{
			Version:  "3.6",
			Payload:  json.RawMessage(rawPayload),
			Checksum: hex.EncodeToString(sum[:]),
		}
	}

	s.auditLog(r, "backup_download", fmt.Sprintf("encrypted=%v peers=%d", env.Encrypted, len(st.Peers)))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ww-game-backup-%s.json"`, time.Now().Format("20060102-1504")))
	_ = json.NewEncoder(w).Encode(env)
}

func validateRestorePayload(b *BackupPayload) error {
	if !netops.ValidatePeerName(b.State.AdminUser) || !config.IsValidPasswordHash(b.State.PasswordHash) {
		return errors.New("اطلاعات ادمین یا فرمت هش رمز عبور در فایل بکاپ نامعتبر است")
	}
	if b.State.APIKey != "" && (len(b.State.APIKey) < 16 || strings.ContainsAny(b.State.APIKey, "\r\n\t ")) {
		return errors.New("کلید API در فایل بکاپ نامعتبر یا کوتاه است")
	}

	tun := &b.State.Tunnel
	if tun.Engine != "" && tun.Engine != "waterwall-ping" && tun.Engine != "amneziawg" {
		return errors.New("موتور تانل در بکاپ نامعتبر است")
	}
	if tun.WGDev == "" {
		tun.WGDev = "wg0"
	}
	for _, ifName := range []string{tun.WGDev, tun.TunDev, tun.RouteDev, tun.InnerWG.Dev, tun.IranWAN} {
		if ifName != "" && !netops.ValidateInterface(ifName) {
			return fmt.Errorf("نام اینترفیس نامعتبر در بکاپ: %q", ifName)
		}
	}
	for _, ipVal := range []string{tun.IranIP, tun.IranWANIP, tun.DeployedNodeIP, tun.TunTrIP, tun.TunIrIP, tun.WGServerIP, tun.InnerWG.TunTrIP, tun.InnerWG.TunIrIP} {
		if ipVal != "" && !netops.ValidateIPv4(ipVal) {
			return fmt.Errorf("آی‌پی IPv4 نامعتبر در تنظیمات تانل بکاپ: %q", ipVal)
		}
	}
	if tun.WGServerIP == "" {
		tun.WGServerIP = "10.100.0.1"
	}
	if tun.WGSubnet == "" {
		tun.WGSubnet = "10.100.0.0/22"
	}
	wgNetIP, wgNet, err := net.ParseCIDR(tun.WGSubnet)
	if err != nil || wgNetIP.To4() == nil {
		return fmt.Errorf("زیرشبکه wg_subnet باید یک CIDR معتبر IPv4 باشد")
	}
	if ones, bits := wgNet.Mask.Size(); bits != 32 || ones < 16 || ones > 30 {
		return fmt.Errorf("پیشوند زیرشبکه wg_subnet باید بین /16 تا /30 باشد")
	}
	if !wgNet.Contains(net.ParseIP(tun.WGServerIP)) {
		return fmt.Errorf("آی‌پی سرور وایرگارد (%s) خارج از زیرشبکه %s است", tun.WGServerIP, tun.WGSubnet)
	}
	for _, p := range []int{tun.WGPort, tun.InnerWG.Port, tun.AWG.Port} {
		if p != 0 && !netops.ValidatePort(p) {
			return fmt.Errorf("پورت نامعتبر در بکاپ: %d", p)
		}
	}
	if tun.TunMTU != 0 && (tun.TunMTU < 1280 || tun.TunMTU > 1440) {
		return errors.New("tun_mtu نامعتبر در بکاپ")
	}
	if tun.WGMTU != 0 && (tun.WGMTU < 1200 || tun.WGMTU > 1360) {
		return errors.New("wg_mtu نامعتبر در بکاپ")
	}
	if tun.InnerWG.MTU != 0 && (tun.InnerWG.MTU < 1200 || tun.InnerWG.MTU > 1380) {
		return errors.New("inner_wg.mtu نامعتبر در بکاپ")
	}
	for _, key := range []string{
		tun.AWG.IranPriv, tun.AWG.IranPub, tun.AWG.TurkeyPriv, tun.AWG.TurkeyPub, tun.AWG.PSK,
		tun.InnerWG.IranPriv, tun.InnerWG.IranPub, tun.InnerWG.TurkeyPriv, tun.InnerWG.TurkeyPub, tun.InnerWG.PSK,
	} {
		if key != "" && !netops.ValidateWGKey(key) {
			return errors.New("کلید تانل در فایل بکاپ نامعتبر است")
		}
	}
	if b.WGPrivKey != "" || b.WGPubKey != "" {
		if !netops.ValidateWGKey(b.WGPrivKey) || !netops.ValidateWGKey(b.WGPubKey) {
			return errors.New("کلیدهای سرور وایرگارد در بکاپ نامعتبر هستند")
		}
		if derived, dErr := netops.DeriveWGPubKey(b.WGPrivKey); dErr != nil || derived != strings.TrimSpace(b.WGPubKey) {
			return errors.New("کلید عمومی سرور وایرگارد در بکاپ با کلید خصوصی مطابقت ندارد")
		}
	}

	if len(b.State.Nodes) > 20 {
		return errors.New("تعداد نودهای بکاپ از سقف مجاز (۲۰) بیشتر است")
	}
	if len(b.State.Peers) > 4096 {
		return errors.New("تعداد پلیرهای بکاپ از سقف مجاز (۴۰۹۶) بیشتر است")
	}
	if len(b.State.GameSubnets) > 4096 {
		return errors.New("تعداد رنج‌های گیم در بکاپ از سقف مجاز (۴۰۹۶) بیشتر است")
	}

	seenNodeID := make(map[string]bool)
	for i := range b.State.Nodes {
		n := &b.State.Nodes[i]
		n.Name = netops.SanitizeSingleLine(n.Name, 64)
		if strings.TrimSpace(n.ID) == "" {
			return fmt.Errorf("شناسه نود '%s' در بکاپ خالی است", n.Name)
		}
		if seenNodeID[n.ID] {
			return fmt.Errorf("شناسه نود تکراری در بکاپ: %s", n.ID)
		}
		seenNodeID[n.ID] = true
		if !netops.ValidateIPv4(n.IP) || !netops.ValidatePort(n.Port) {
			return fmt.Errorf("آی‌پی یا پورت نود '%s' در بکاپ نامعتبر است", n.Name)
		}
		if n.CertFP != "" && !netops.ValidateHex64(n.CertFP) {
			return fmt.Errorf("اثرانگشت TLS نود '%s' نامعتبر است", n.Name)
		}
		if len(n.Secret) < 16 || strings.ContainsAny(n.Secret, "\r\n") {
			return fmt.Errorf("کلید امنیتی نود '%s' نامعتبر است", n.Name)
		}
		if n.WANInterface != "" && !netops.ValidateInterface(n.WANInterface) {
			return fmt.Errorf("نام WAN نود '%s' نامعتبر است", n.Name)
		}
	}

	seenPeerID := make(map[string]bool)
	seenPeerName := make(map[string]bool)
	seenPeerIP := make(map[string]bool)
	seenPeerPub := make(map[string]bool)
	for i := range b.State.Peers {
		p := &b.State.Peers[i]
		if strings.TrimSpace(p.ID) == "" || !netops.ValidatePeerName(p.Name) || !netops.ValidateIPv4(p.IP) {
			return fmt.Errorf("شناسه، نام یا آی‌پی پلیر '%s' در بکاپ نامعتبر است", p.Name)
		}
		if math.IsNaN(p.LimitGB) || math.IsInf(p.LimitGB, 0) || p.LimitGB < 0 || p.LimitGB > MaxPeerLimitGB {
			return fmt.Errorf("سقف حجم پلیر '%s' در بکاپ نامعتبر است", p.Name)
		}
		if seenPeerID[p.ID] || seenPeerName[strings.ToLower(p.Name)] || seenPeerIP[p.IP] || seenPeerPub[p.PublicKey] {
			return fmt.Errorf("اطلاعات تکراری (ID/Name/IP/Key) برای پلیر '%s' در بکاپ", p.Name)
		}
		pIP4 := net.ParseIP(p.IP).To4()
		if pIP4 == nil || p.IP == tun.WGServerIP || !wgNet.Contains(pIP4) || pIP4[3] == 0 || pIP4[3] == 255 {
			return fmt.Errorf("آی‌پی پلیر '%s' (%s) خارج از محدوده مجاز زیرشبکه %s است", p.Name, p.IP, tun.WGSubnet)
		}
		seenPeerID[p.ID] = true
		seenPeerName[strings.ToLower(p.Name)] = true
		seenPeerIP[p.IP] = true
		seenPeerPub[p.PublicKey] = true

		if !netops.ValidateWGKey(p.PublicKey) || (p.PrivateKey != "" && !netops.ValidateWGKey(p.PrivateKey)) || (p.PresharedKey != "" && !netops.ValidateWGKey(p.PresharedKey)) {
			return fmt.Errorf("کلید وایرگارد پلیر '%s' نامعتبر است", p.Name)
		}
		if p.PrivateKey != "" {
			if derived, dErr := netops.DeriveWGPubKey(p.PrivateKey); dErr != nil || derived != p.PublicKey {
				return fmt.Errorf("کلید عمومی و خصوصی پلیر '%s' در بکاپ با هم مطابقت ندارند", p.Name)
			}
		}
		validAllowed, err := netops.ValidateAllowedIPsList(p.AllowedIPs)
		if err != nil {
			return fmt.Errorf("فیلد AllowedIPs پلیر '%s' نامعتبر است: %w", p.Name, err)
		}
		p.AllowedIPs = validAllowed
	}

	validSubnets := make([]string, 0, len(b.State.GameSubnets))
	for _, raw := range b.State.GameSubnets {
		c, err := netops.NormalizeCIDR(raw)
		if err != nil {
			return fmt.Errorf("رنج گیم نامعتبر در بکاپ (%s): %w", raw, err)
		}
		validSubnets = append(validSubnets, c)
	}
	b.State.GameSubnets = validSubnets
	if b.State.SplitLock && len(validSubnets) == 0 {
		return errors.New("در بکاپ قفل گیم فعال است ولی لیست رنج‌های مجاز خالی است")
	}

	b.State.Watchdog.ServerLabel = netops.SanitizeSingleLine(b.State.Watchdog.ServerLabel, 64)
	if b.State.Watchdog.TGAPIBase != "" {
		vb, err := netops.ValidateTelegramBaseURL(b.State.Watchdog.TGAPIBase)
		if err != nil {
			return fmt.Errorf("آدرس Telegram API در بکاپ نامعتبر است: %w", err)
		}
		b.State.Watchdog.TGAPIBase = vb
	}
	if b.State.Watchdog.TGEnabled && (!netops.ValidateBotToken(b.State.Watchdog.TGBotToken) || !netops.ValidateChatID(b.State.Watchdog.TGChatID)) {
		b.State.Watchdog.TGEnabled = false
	}
	return nil
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	// Serialize restore requests to prevent concurrent 45MB RAM/PBKDF2 CPU spikes
	select {
	case s.restoreSem <- struct{}{}:
		defer func() { <-s.restoreSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "عملیات بازیابی دیگری هم‌اکنون در حال اجراست"})
		return
	}

	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "حجم فایل بکاپ از سقف مجاز ۱۰ مگابایت بیشتر است"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "خواندن فایل بکاپ ناموفق بود"})
		return
	}

	// Support BOTH {"passphrase":"...", "envelope":{...}} (UTF-8 safe for Persian passphrases) AND raw BackupEnvelope JSON
	var passphrase string
	var env BackupEnvelope
	var wrapped struct {
		Passphrase string          `json:"passphrase"`
		Envelope   json.RawMessage `json:"envelope"`
	}
	if json.Unmarshal(rawBody, &wrapped) == nil && len(wrapped.Envelope) > 0 {
		passphrase = wrapped.Passphrase
		if err := json.Unmarshal(wrapped.Envelope, &env); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "فایل بکاپ JSON نامعتبر است"})
			return
		}
	} else {
		passphrase = r.Header.Get("X-Backup-Passphrase")
		if err := json.Unmarshal(rawBody, &env); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "فایل بکاپ JSON نامعتبر است"})
			return
		}
	}

	var payload BackupPayload
	if env.Encrypted {
		if passphrase == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "این بکاپ رمزنگاری شده است؛ رمز آن را وارد کنید"})
			return
		}
		plain, err := config.DecryptAESGCM(env.Salt, env.Nonce, env.Ciphertext, passphrase)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "رمز بکاپ اشتباه است یا فایل دستکاری شده است"})
			return
		}
		if err := json.Unmarshal(plain, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "محتوای رمزگشایی‌شده بکاپ نامعتبر است"})
			return
		}
	} else if len(env.Payload) > 0 {
		// Mandatory SHA-256 checksum on v3.x signed envelopes (cannot be bypassed by deleting "checksum")
		if env.Checksum == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "امضای Checksum در فایل بکاپ وجود ندارد"})
			return
		}
		sum := sha256.Sum256(env.Payload)
		expected := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(env.Checksum)), []byte(expected)) != 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "عدم تطابق Checksum فایل بکاپ؛ فایل ناقص یا دستکاری شده است"})
			return
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ساختار payload بکاپ نامعتبر است"})
			return
		}
	} else if env.State != nil && !strings.HasPrefix(env.Version, "3.") {
		payload = BackupPayload{
			Version:    env.Version,
			ExportedAt: env.ExportedAt,
			State:      *env.State,
			WGPrivKey:  env.WGPrivKey,
			WGPubKey:   env.WGPubKey,
		}
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "فایل بکاپ خالی یا نامعتبر است"})
		return
	}

	if err := validateRestorePayload(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.watchdog.Pause()
	defer s.watchdog.Resume()
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()

	cur := s.store.Snapshot()
	payload.State.ListenAddr = cur.ListenAddr
	payload.State.BasePath = cur.BasePath
	payload.State.Mode = "master"

	preserveTunnel := r.URL.Query().Get("preserve_tunnel") == "1"
	tunnelRedeployRequired := false
	// Migration mode: preserve ENTIRE current server tunnel transport AND its live deployed node record
	if preserveTunnel {
		savedSubnet := payload.State.Tunnel.WGSubnet
		savedSrvIP := payload.State.Tunnel.WGServerIP
		payload.State.Tunnel = cur.Tunnel
		if savedSubnet != "" && !cur.Tunnel.Deployed {
			payload.State.Tunnel.WGSubnet = savedSubnet
			payload.State.Tunnel.WGServerIP = savedSrvIP
		}
		if cur.Tunnel.Deployed {
			// Verify all restored peer IPs fit inside the preserved server's active WGSubnet!
			if _, curWGNet, pErr := net.ParseCIDR(cur.Tunnel.WGSubnet); pErr == nil {
				for _, p := range payload.State.Peers {
					if p.IP == cur.Tunnel.WGServerIP || !curWGNet.Contains(net.ParseIP(p.IP)) {
						writeJSON(w, http.StatusBadRequest, map[string]string{
							"error": fmt.Sprintf("آی‌پی پلیر '%s' (%s) با زیرشبکه فعلی سرور (%s) ناسازگار است", p.Name, p.IP, cur.Tunnel.WGSubnet),
						})
						return
					}
				}
			}
			if liveNode, ok := cur.DeployedNode(); ok {
				found := false
				for i := range payload.State.Nodes {
					if payload.State.Nodes[i].ID == liveNode.ID {
						payload.State.Nodes[i] = liveNode
						found = true
						break
					}
				}
				if !found {
					payload.State.Nodes = append(payload.State.Nodes, liveNode)
				}
				payload.State.ActiveNodeID = liveNode.ID
			}
		}
	} else if payload.State.Tunnel.Deployed {
		// Full restore without preserve_tunnel=1: if current host is NOT already running this exact tunnel,
		// mark Deployed=false so Watchdog does NOT restart the previous server's Exit Node or run mismatched services!
		sameLiveTunnel := cur.Tunnel.Deployed &&
			cur.Tunnel.Engine == payload.State.Tunnel.Engine &&
			cur.Tunnel.DeployedNodeID == payload.State.Tunnel.DeployedNodeID &&
			cur.Tunnel.IranIP == payload.State.Tunnel.IranIP
		if !sameLiveTunnel {
			payload.State.Tunnel.Deployed = false
			payload.State.Tunnel.DeployedNodeID = ""
			payload.State.Tunnel.DeployedNodeIP = ""
			tunnelRedeployRequired = true
		}
	}

	// Snapshot BOTH cur.Tunnel.WGDev AND targetWGDev (when different) for lossless rollback
	type wgBackup struct {
		dev     string
		priv    string
		pub     string
		hadKeys bool
		conf    []byte
		hadConf bool
	}
	snapWG := func(dev string) wgBackup {
		priv, pub, hadK := netops.ReadWGServerKeysIfExist(dev)
		conf, hadC := netops.ReadWGConfIfExist(dev)
		return wgBackup{dev: dev, priv: priv, pub: pub, hadKeys: hadK, conf: conf, hadConf: hadC}
	}
	restoreWGFiles := func(bk wgBackup) {
		if bk.dev == "" {
			return
		}
		if bk.hadKeys {
			_ = netops.WriteWGServerKeys(bk.dev, bk.priv, bk.pub)
		} else {
			netops.RemoveWGServerKeys(bk.dev)
		}
		if bk.hadConf {
			_ = netops.WriteWGConfRaw(bk.dev, bk.conf)
		} else {
			netops.RemoveWGConf(bk.dev)
		}
	}

	curWGBk := snapWG(cur.Tunnel.WGDev)
	targetWGDev := payload.State.Tunnel.WGDev
	var targetWGBk wgBackup
	diffWGDev := targetWGDev != "" && targetWGDev != cur.Tunnel.WGDev
	if diffWGDev {
		targetWGBk = snapWG(targetWGDev)
	}

	if err := s.store.ReplaceState(payload.State); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if payload.WGPrivKey != "" && payload.WGPubKey != "" {
		if err := netops.WriteWGServerKeys(targetWGDev, payload.WGPrivKey, payload.WGPubKey); err != nil {
			_ = s.store.ReplaceState(cur)
			restoreWGFiles(curWGBk)
			if diffWGDev {
				restoreWGFiles(targetWGBk)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "خطا در بازیابی کلید وایرگارد (بازگردانی شد): " + err.Error()})
			return
		}
	}

	if payload.State.Tunnel.Deployed {
		if err := s.syncKernelWG(); err != nil {
			_ = s.store.ReplaceState(cur)
			restoreWGFiles(curWGBk)
			if diffWGDev {
				restoreWGFiles(targetWGBk)
			}
			if cur.Tunnel.Deployed {
				_ = s.syncKernelWG()
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "همگام‌سازی wg0 خطا داد و وضعیت قبلی بازگردانی شد: " + err.Error()})
			return
		}
		if diffWGDev && cur.Tunnel.Deployed {
			netops.StopWGInterface(cur.Tunnel.WGDev)
		}
	} else if cur.Tunnel.Deployed || cur.SplitLock {
		// Cleanly tear down previous server's active SplitLock, wg0, tunnel engines, and PBR/iptables rules!
		_ = s.syncKernelSplitLock()
		if cur.Tunnel.Deployed {
			netops.StopWGInterface(cur.Tunnel.WGDev)
			netops.StopWaterWall(cur.Tunnel.InnerWG.Dev)
			netops.StopAmneziaWGForTunnel(cur.Tunnel)
			oldPorts := []int{cur.Tunnel.InnerWG.Port, cur.Tunnel.AWG.Port}
			netops.CleanupEngineRules("iran", cur.Tunnel.WGDev, cur.Tunnel.WGSubnet, cur.Tunnel.IranWAN, cur.Tunnel.DeployedNodeIP, oldPorts, cur.Tunnel.TunDev, cur.Tunnel.RouteDev, cur.Tunnel.InnerWG.Dev, "ww0", "wgtun0", "awg0")
		}
	}
	s.invalidateStatsCache()
	s.pool.CloseAll()
	s.watchdog.ResetState()
	s.revokeAllSessions()
	s.auditLog(r, "backup_restore", fmt.Sprintf("peers=%d preserve_tunnel=%v redeploy_req=%v", len(payload.State.Peers), preserveTunnel, tunnelRedeployRequired))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":                       true,
		"relogin":                  true,
		"tunnel_redeploy_required": tunnelRedeployRequired,
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
