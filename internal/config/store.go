package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultDataDir       = "/etc/ww-game-panel"
	DefaultWWDir         = "/opt/waterwall"
	CurrentSchemaVersion = 3
	maxStateFileBytes    = 16 << 20 // 16MB safety cap
)

type NodeConfig struct {
	ID           string `json:"id"`
	Enabled      bool   `json:"enabled"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Secret       string `json:"secret"`
	CertFP       string `json:"cert_fp"`
	WANInterface string `json:"wan_if"`
	PairedAt     int64  `json:"paired_at"`
}

type AmneziaParams struct {
	Port       int    `json:"port"`
	Jc         int    `json:"jc"`
	Jmin       int    `json:"jmin"`
	Jmax       int    `json:"jmax"`
	S1         int    `json:"s1"`
	S2         int    `json:"s2"`
	H1         uint32 `json:"h1"`
	H2         uint32 `json:"h2"`
	H3         uint32 `json:"h3"`
	H4         uint32 `json:"h4"`
	PSK        string `json:"psk,omitempty"`
	IranPriv   string `json:"iran_priv,omitempty"`
	IranPub    string `json:"iran_pub"`
	TurkeyPriv string `json:"turkey_priv,omitempty"`
	TurkeyPub  string `json:"turkey_pub"`
}

type InnerWGParams struct {
	Dev        string `json:"dev"`
	Port       int    `json:"port"`
	TunTrIP    string `json:"tun_tr_ip"`
	TunIrIP    string `json:"tun_ir_ip"`
	MTU        int    `json:"mtu"`
	PSK        string `json:"psk,omitempty"`
	IranPriv   string `json:"iran_priv,omitempty"`
	IranPub    string `json:"iran_pub"`
	TurkeyPriv string `json:"turkey_priv,omitempty"`
	TurkeyPub  string `json:"turkey_pub"`
}

type TunnelConfig struct {
	Deployed       bool          `json:"deployed"`
	DeployedNodeID string        `json:"deployed_node_id"`
	DeployedNodeIP string        `json:"deployed_node_ip"`
	Engine         string        `json:"engine"`
	IranIP         string        `json:"iran_ip"`
	IranWAN        string        `json:"iran_wan"`
	IranWANIP      string        `json:"iran_wan_ip"`
	TunDev         string        `json:"tun_dev"`
	RouteDev       string        `json:"route_dev"`
	TunTrIP        string        `json:"tun_tr_ip"`
	TunIrIP        string        `json:"tun_ir_ip"`
	TunMTU         int           `json:"tun_mtu"`
	InnerWG        InnerWGParams `json:"inner_wg"`
	WGDev          string        `json:"wg_dev"`
	WGSubnet       string        `json:"wg_subnet"`
	WGServerIP     string        `json:"wg_server_ip"`
	WGPort         int           `json:"wg_port"`
	WGMTU          int           `json:"wg_mtu"`
	AWG            AmneziaParams `json:"awg"`
	DeployedAt     int64         `json:"deployed_at"`
}

type Peer struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	IP             string  `json:"ip"`
	PrivateKey     string  `json:"private_key"`
	PublicKey      string  `json:"public_key"`
	PresharedKey   string  `json:"preshared_key,omitempty"`
	AllowedIPs     string  `json:"allowed_ips"`
	BlockIPv6      bool    `json:"block_ipv6"`
	Enabled        bool    `json:"enabled"`
	LimitGB        float64 `json:"limit_gb"`
	ExpiresAt      int64   `json:"expires_at"`
	TotalRX        uint64  `json:"total_rx"`
	TotalTX        uint64  `json:"total_tx"`
	LastKernelRX   uint64  `json:"last_kernel_rx"`
	LastKernelTX   uint64  `json:"last_kernel_tx"`
	LastHandshake  int64   `json:"last_handshake"`
	CreatedAt      int64   `json:"created_at"`
	DisabledAt     int64   `json:"disabled_at,omitempty"`
	DisabledReason string  `json:"disabled_reason,omitempty"`
}

type WatchdogConfig struct {
	Enabled         bool   `json:"enabled"`
	AutoFallback    bool   `json:"auto_fallback"`
	IntervalSec     int    `json:"interval_sec"`
	LossWarnPct     int    `json:"loss_warn_pct"`
	LossCritPct     int    `json:"loss_crit_pct"`
	RTTWarnMs       int    `json:"rtt_warn_ms"`
	FailThreshold   int    `json:"fail_threshold"`
	RestartCooldown int    `json:"restart_cooldown"`
	TGEnabled       bool   `json:"tg_enabled"`
	TGBotToken      string `json:"tg_bot_token"`
	TGChatID        string `json:"tg_chat_id"`
	TGViaNode       bool   `json:"tg_via_node"`
	TGAPIBase       string `json:"tg_api_base"`
	ServerLabel     string `json:"server_label"`
}

type MetricPoint struct {
	Timestamp int64  `json:"ts"`
	LossPct   int    `json:"loss"`
	AvgRTTMs  int    `json:"rtt"`
	MaxRTTMs  int    `json:"max_rtt,omitempty"`
	State     string `json:"state"`
}

type State struct {
	SchemaVersion  int            `json:"schema_version"`
	Mode           string         `json:"mode"`
	ListenAddr     string         `json:"listen_addr"`
	BasePath       string         `json:"base_path"`
	AdminUser      string         `json:"admin_user"`
	PasswordHash   string         `json:"password_hash"`
	APIKey         string         `json:"api_key"`
	NodeSecret     string         `json:"node_secret"`
	PrevNodeSecret string         `json:"prev_node_secret,omitempty"`
	NodeCertFP     string         `json:"node_cert_fp"`
	NodePublicIP   string         `json:"node_public_ip"`
	NodeWAN        string         `json:"node_wan"`
	NodeWANIP      string         `json:"node_wan_ip"`
	NodePort       int            `json:"node_port"`
	Nodes          []NodeConfig   `json:"nodes"`
	ActiveNodeID   string         `json:"active_node_id"`
	PairedNode     NodeConfig     `json:"paired_node"`
	Tunnel         TunnelConfig   `json:"tunnel"`
	PrevTunnel     *TunnelConfig  `json:"prev_tunnel,omitempty"`
	Peers          []Peer         `json:"peers"`
	SplitLock      bool           `json:"split_lock"`
	GameSubnets    []string       `json:"game_subnets"`
	Watchdog       WatchdogConfig `json:"watchdog"`
	LastQuotaTime  int64          `json:"last_quota_time,omitempty"`
}

func (st State) FindNodeByID(id string) (NodeConfig, bool) {
	if id != "" {
		for _, n := range st.Nodes {
			if n.ID == id {
				return n, true
			}
		}
		return NodeConfig{}, false
	}
	if st.PairedNode.Enabled && st.PairedNode.IP != "" {
		return st.PairedNode, true
	}
	return NodeConfig{}, false
}

func (st State) DeployedNode() (NodeConfig, bool) {
	if st.Tunnel.Deployed && st.Tunnel.DeployedNodeID != "" {
		return st.FindNodeByID(st.Tunnel.DeployedNodeID)
	}
	return st.FindNodeByID(st.ActiveNodeID)
}

type Store struct {
	mu           sync.RWMutex
	dataDir      string
	filePath     string
	backupPath   string
	lockPath     string
	metricsPath  string
	state        State
	dirty        bool
	lastBakWrite time.Time

	metricsMu  sync.RWMutex
	flushMu    sync.Mutex
	metrics    []MetricPoint
	metricsSeq uint64
	flushedSeq uint64
}

func DefaultState(mode string) State {
	host, _ := os.Hostname()
	if host == "" {
		host = "ww-game-server"
	}
	if len(host) > 48 {
		host = host[:48]
	}
	return State{
		SchemaVersion: CurrentSchemaVersion,
		Mode:          mode,
		ListenAddr:    "0.0.0.0:2096",
		BasePath:      "/",
		AdminUser:     "admin",
		APIKey:        "wwg_api_" + RandomHex(24),
		NodeSecret:    RandomHex(32),
		NodePort:      8443,
		Nodes:         []NodeConfig{},
		Tunnel: TunnelConfig{
			Engine:   "waterwall-ping",
			TunDev:   "ww0",
			RouteDev: "wgtun0",
			TunTrIP:  "10.200.0.1",
			TunIrIP:  "10.200.0.2",
			TunMTU:   1380,
			InnerWG: InnerWGParams{
				Dev:     "wgtun0",
				Port:    51821,
				TunTrIP: "10.201.0.1",
				TunIrIP: "10.201.0.2",
				MTU:     1300,
			},
			WGDev:      "wg0",
			WGSubnet:   "10.100.0.0/22",
			WGServerIP: "10.100.0.1",
			WGPort:     51820,
			WGMTU:      1280,
		},
		Peers:     []Peer{},
		SplitLock: false,
		GameSubnets: []string{
			"1.1.1.1/32",
			"1.0.0.1/32",
			"8.8.8.8/32",
			"8.8.4.4/32",
		},
		Watchdog: WatchdogConfig{
			Enabled:         true,
			AutoFallback:    false,
			IntervalSec:     15,
			LossWarnPct:     10,
			LossCritPct:     80,
			RTTWarnMs:       150,
			FailThreshold:   3,
			RestartCooldown: 120,
			TGViaNode:       true,
			TGAPIBase:       "https://api.telegram.org",
			ServerLabel:     host,
		},
	}
}

// cleanupOrphanTmpFiles removes stale temp files older than 60s so active CLI writers are never disturbed.
func cleanupOrphanTmpFiles(dir string) {
	cutoff := time.Now().Add(-60 * time.Second)
	for _, pat := range []string{".wwg-tmp-*", ".wwg-tls-*"} {
		matches, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if info, sErr := os.Stat(m); sErr == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(m)
			}
		}
	}
}

func hardenDataDirPermissions(dataDir string) {
	_ = os.Chmod(dataDir, 0700)
	for _, fn := range []string{"state.json", "state.json.bak", "metrics.json", "master.key", "node.key"} {
		p := filepath.Join(dataDir, fn)
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0600)
		}
	}
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", path, maxBytes)
	}
	return os.ReadFile(path)
}

// unmarshalValidState rejects empty/null/{} JSON blobs so power-loss truncation to "{}" or "null"
// triggers automatic recovery from state.json.bak instead of wiping peers and overwriting .bak!
func unmarshalValidState(raw []byte, mode string) (State, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return State{}, false
	}
	var probe State
	if err := json.Unmarshal(raw, &probe); err != nil {
		return State{}, false
	}
	if probe.SchemaVersion == 0 && probe.Mode == "" && probe.PasswordHash == "" && probe.NodeCertFP == "" &&
		probe.APIKey == "" && probe.NodeSecret == "" && len(probe.Peers) == 0 && len(probe.Nodes) == 0 {
		return State{}, false
	}
	cand := DefaultState(mode)
	if err := json.Unmarshal(raw, &cand); err != nil {
		return State{}, false
	}
	normalizeStateStruct(&cand, mode)
	return cand, true
}

func (s *Store) withSharedFileLock(fn func() error) error {
	f, err := os.Open(s.lockPath)
	if err != nil {
		return fn()
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err == nil {
		defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	}
	return fn()
}

// LoadReadOnly loads state.json (falling back to state.json.bak if corrupted/missing) without modifying disk.
func LoadReadOnly(dataDir, mode string) (*Store, error) {
	fp := filepath.Join(dataDir, "state.json")
	bp := filepath.Join(dataDir, "state.json.bak")
	s := &Store{
		dataDir:     dataDir,
		filePath:    fp,
		backupPath:  bp,
		lockPath:    filepath.Join(dataDir, ".state.lock"),
		metricsPath: filepath.Join(dataDir, "metrics.json"),
		state:       DefaultState(mode),
		metrics:     []MetricPoint{},
	}

	var loadErr error
	_ = s.withSharedFileLock(func() error {
		raw, err := readFileCapped(fp, maxStateFileBytes)
		if err == nil && len(raw) > 0 {
			if cand, ok := unmarshalValidState(raw, mode); ok {
				s.state = cand
				return nil
			}
		}
		if bRaw, bErr := readFileCapped(bp, maxStateFileBytes); bErr == nil && len(bRaw) > 0 {
			if cand, ok := unmarshalValidState(bRaw, mode); ok {
				s.state = cand
				return nil
			}
		}
		if err != nil {
			loadErr = err
		} else {
			loadErr = errors.New("state.json and state.json.bak are unreadable or corrupted")
		}
		return loadErr
	})
	if loadErr != nil {
		return nil, loadErr
	}
	return s, nil
}

func LoadOrInit(dataDir, mode string) (*Store, bool, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, false, err
	}
	cleanupOrphanTmpFiles(dataDir)
	hardenDataDirPermissions(dataDir)

	fp := filepath.Join(dataDir, "state.json")
	bp := filepath.Join(dataDir, "state.json.bak")
	mp := filepath.Join(dataDir, "metrics.json")
	s := &Store{
		dataDir:     dataDir,
		filePath:    fp,
		backupPath:  bp,
		lockPath:    filepath.Join(dataDir, ".state.lock"),
		metricsPath: mp,
		state:       DefaultState(mode),
		metrics:     []MetricPoint{},
	}

	if mRaw, err := readFileCapped(mp, maxStateFileBytes); err == nil {
		var pts []MetricPoint
		if json.Unmarshal(mRaw, &pts) == nil && pts != nil {
			s.metrics = pts
		} else {
			log.Printf("[Store] WARNING: metrics.json corrupted; resetting metrics history")
			_ = os.Rename(mp, mp+".corrupt")
		}
	}

	var isNew bool
	var needSave bool
	err := s.withFileLock(func() error {
		raw, rErr := readFileCapped(fp, maxStateFileBytes)
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				if bRaw, bErr := readFileCapped(bp, maxStateFileBytes); bErr == nil {
					if cand, ok := unmarshalValidState(bRaw, mode); ok {
						log.Printf("[Store] Recovered state.json from rolling backup %s", bp)
						s.state = cand
						needSave = true
						return nil
					}
				}
				isNew = true
				needSave = true
				return nil
			}
			return rErr
		}

		if cand, ok := unmarshalValidState(raw, mode); ok {
			s.state = cand
			if normalizeStateStruct(&s.state, mode) {
				needSave = true
			}
			return nil
		}

		if bRaw, bErr := readFileCapped(bp, maxStateFileBytes); bErr == nil {
			if backupSt, ok := unmarshalValidState(bRaw, mode); ok {
				log.Printf("[Store] WARNING: state.json corrupted; recovered automatically from state.json.bak")
				s.state = backupSt
				needSave = true
				return nil
			}
		}
		if len(raw) == 0 {
			log.Printf("[Store] WARNING: 0-byte state.json with no backup; quarantining and reinitializing")
			_ = os.Rename(fp, fp+".corrupt")
			isNew = true
			needSave = true
			return nil
		}
		return fmt.Errorf("failed to parse state.json (no valid backup available)")
	})
	if err != nil {
		return nil, false, err
	}
	if needSave {
		if err := s.Save(); err != nil {
			if isNew {
				return nil, false, err
			}
			log.Printf("[Store] WARNING: could not persist normalized/recovered state.json: %v", err)
		}
	}
	return s, isNew, nil
}

func cloneState(st State) State {
	cp := st
	cp.Peers = append([]Peer(nil), st.Peers...)
	cp.Nodes = append([]NodeConfig(nil), st.Nodes...)
	cp.GameSubnets = append([]string(nil), st.GameSubnets...)
	if st.PrevTunnel != nil {
		pt := *st.PrevTunnel
		cp.PrevTunnel = &pt
	}
	return cp
}

func normalizeStateStruct(st *State, mode string) bool {
	changed := false
	if st.SchemaVersion < CurrentSchemaVersion {
		st.SchemaVersion = CurrentSchemaVersion
		changed = true
	}
	if mode != "" && st.Mode == "" {
		st.Mode = mode
		changed = true
	}
	if st.APIKey == "" {
		st.APIKey = "wwg_api_" + RandomHex(24)
		changed = true
	}
	if st.NodeSecret == "" {
		st.NodeSecret = RandomHex(32)
		changed = true
	}
	if st.Watchdog.IntervalSec < 5 {
		st.Watchdog.IntervalSec = 15
		changed = true
	}
	if st.Watchdog.LossWarnPct < 1 || st.Watchdog.LossWarnPct >= 100 {
		st.Watchdog.LossWarnPct = 10
		changed = true
	}
	if st.Watchdog.LossCritPct <= st.Watchdog.LossWarnPct || st.Watchdog.LossCritPct > 100 {
		st.Watchdog.LossCritPct = 80
		if st.Watchdog.LossCritPct <= st.Watchdog.LossWarnPct {
			st.Watchdog.LossCritPct = st.Watchdog.LossWarnPct + 10
			if st.Watchdog.LossCritPct > 100 {
				st.Watchdog.LossCritPct = 100
			}
		}
		changed = true
	}
	if st.Watchdog.RTTWarnMs < 10 {
		st.Watchdog.RTTWarnMs = 150
		changed = true
	}
	if st.Watchdog.FailThreshold < 1 {
		st.Watchdog.FailThreshold = 3
		changed = true
	}
	if st.Watchdog.RestartCooldown < 30 {
		st.Watchdog.RestartCooldown = 120
		changed = true
	}
	if st.Watchdog.TGAPIBase == "" {
		st.Watchdog.TGAPIBase = "https://api.telegram.org"
		changed = true
	}
	if st.Peers == nil {
		st.Peers = []Peer{}
	}
	if st.Nodes == nil {
		st.Nodes = []NodeConfig{}
	}
	if len(st.Nodes) == 0 && st.PairedNode.Enabled && st.PairedNode.IP != "" {
		n := st.PairedNode
		if n.ID == "" {
			n.ID = RandomHex(6)
		}
		st.Nodes = []NodeConfig{n}
		st.ActiveNodeID = n.ID
		st.PairedNode = n
		changed = true
	}
	syncActiveNodeStruct(st)

	if st.Tunnel.Deployed && st.Tunnel.DeployedNodeID == "" && st.ActiveNodeID != "" {
		st.Tunnel.DeployedNodeID = st.ActiveNodeID
		st.Tunnel.DeployedNodeIP = st.PairedNode.IP
		changed = true
	}
	if st.Tunnel.WGDev == "" {
		st.Tunnel.WGDev = "wg0"
		changed = true
	}
	if st.Tunnel.WGSubnet == "" {
		st.Tunnel.WGSubnet = "10.100.0.0/22"
		changed = true
	}
	if st.Tunnel.WGServerIP == "" {
		st.Tunnel.WGServerIP = "10.100.0.1"
		changed = true
	}
	if st.Tunnel.WGPort == 0 {
		st.Tunnel.WGPort = 51820
		changed = true
	}
	if st.Tunnel.WGMTU == 0 {
		st.Tunnel.WGMTU = 1280
		changed = true
	}
	if st.Tunnel.TunTrIP == "" {
		st.Tunnel.TunTrIP = "10.200.0.1"
		changed = true
	}
	if st.Tunnel.TunIrIP == "" {
		st.Tunnel.TunIrIP = "10.200.0.2"
		changed = true
	}
	if st.Tunnel.TunMTU == 0 {
		st.Tunnel.TunMTU = 1380
		changed = true
	}
	if st.Tunnel.InnerWG.Dev == "" {
		st.Tunnel.InnerWG.Dev = "wgtun0"
		changed = true
	}
	if st.Tunnel.InnerWG.Port == 0 {
		st.Tunnel.InnerWG.Port = 51821
		changed = true
	}
	if st.Tunnel.InnerWG.TunTrIP == "" {
		st.Tunnel.InnerWG.TunTrIP = "10.201.0.1"
		changed = true
	}
	if st.Tunnel.InnerWG.TunIrIP == "" {
		st.Tunnel.InnerWG.TunIrIP = "10.201.0.2"
		changed = true
	}
	if st.Tunnel.RouteDev == "" {
		if st.Tunnel.Engine == "amneziawg" {
			st.Tunnel.RouteDev = "awg0"
		} else {
			st.Tunnel.RouteDev = "wgtun0"
		}
		changed = true
	}
	if st.GameSubnets == nil {
		st.GameSubnets = []string{"1.1.1.1/32", "8.8.8.8/32"}
		changed = true
	}
	return changed
}

func syncActiveNodeStruct(st *State) {
	if len(st.Nodes) == 0 {
		st.ActiveNodeID = ""
		st.PairedNode = NodeConfig{}
		return
	}
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNodeID {
			st.PairedNode = n
			return
		}
	}
	st.ActiveNodeID = st.Nodes[0].ID
	st.PairedNode = st.Nodes[0]
}

func WriteFileAtomicSync(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".wwg-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if df, dErr := os.Open(dir); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func (s *Store) withFileLock(fn func() error) error {
	f, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("failed opening state lock %s: %w", s.lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed locking state file: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	return fn()
}

func (s *Store) persistCandidateLocked(cand State, forceBackup bool) error {
	syncActiveNodeStruct(&cand)
	var data []byte
	var err error
	if len(cand.Peers) > 100 {
		data, err = json.Marshal(cand)
	} else {
		data, err = json.MarshalIndent(cand, "", "  ")
	}
	if err != nil {
		return err
	}

	return s.withFileLock(func() error {
		// Rotate .bak on structural updates or every 5 minutes (cuts SSD wear in half under heavy quota ticks)
		if forceBackup || s.lastBakWrite.IsZero() || time.Since(s.lastBakWrite) >= 5*time.Minute {
			if prev, rErr := readFileCapped(s.filePath, maxStateFileBytes); rErr == nil {
				if _, ok := unmarshalValidState(prev, ""); ok {
					if bErr := WriteFileAtomicSync(s.backupPath, prev, 0600); bErr == nil {
						s.lastBakWrite = time.Now()
					}
				}
			}
		}
		if err := WriteFileAtomicSync(s.filePath, data, 0600); err != nil {
			return err
		}
		s.state = cand
		s.dirty = false
		return nil
	})
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistCandidateLocked(cloneState(s.state), true)
}

func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// APIKey returns the current REST API key without cloning the entire state (zero-alloc hot path).
func (s *Store) APIKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.APIKey
}

func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cand := cloneState(s.state)
	if err := fn(&cand); err != nil {
		return err
	}
	return s.persistCandidateLocked(cand, true)
}

func (s *Store) UpdateIfChanged(fn func(st *State) (changed bool, err error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cand := cloneState(s.state)
	changed, err := fn(&cand)
	if err != nil || !changed {
		return err
	}
	return s.persistCandidateLocked(cand, false)
}

// UpdateQuotaBatched updates in-memory state immediately and only flushes to disk when forceFlush is true.
func (s *Store) UpdateQuotaBatched(forceFlush bool, fn func(st *State) (changed bool, urgentFlush bool)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cand := cloneState(s.state)
	changed, urgent := fn(&cand)
	if changed {
		s.state = cand
		s.dirty = true
	}
	if s.dirty && (forceFlush || urgent) {
		return s.persistCandidateLocked(cloneState(s.state), urgent)
	}
	return nil
}

func (s *Store) FlushDirtyState() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.persistCandidateLocked(cloneState(s.state), false)
}

func (s *Store) ReplaceState(newState State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cand := cloneState(newState)
	normalizeStateStruct(&cand, newState.Mode)
	return s.persistCandidateLocked(cand, true)
}

func (s *Store) AppendMetric(pt MetricPoint) {
	if pt.MaxRTTMs == 0 {
		pt.MaxRTTMs = pt.AvgRTTMs
	}
	s.metricsMu.Lock()
	s.metrics = append(s.metrics, pt)
	const maxPoints = 5760
	if len(s.metrics) > maxPoints {
		s.metrics = s.metrics[len(s.metrics)-maxPoints:]
	}
	s.metricsSeq++
	s.metricsMu.Unlock()
}

func (s *Store) MetricsSince(sinceUnix int64) []MetricPoint {
	s.metricsMu.RLock()
	defer s.metricsMu.RUnlock()
	n := len(s.metrics)
	if n == 0 {
		return []MetricPoint{}
	}
	maxValid := time.Now().Unix() + 120
	out := make([]MetricPoint, 0, n)
	for _, pt := range s.metrics {
		if (sinceUnix <= 0 || pt.Timestamp >= sinceUnix) && pt.Timestamp <= maxValid {
			out = append(out, pt)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp < out[j].Timestamp })
	return out
}

// DownsampledMetricsSince caps response points to maxPoints (preserving max_rtt & max_loss per bucket)
// to save mobile bandwidth on 24h ranges.
func (s *Store) DownsampledMetricsSince(sinceUnix int64, maxPoints int) []MetricPoint {
	pts := s.MetricsSince(sinceUnix)
	if maxPoints <= 0 || len(pts) <= maxPoints {
		return pts
	}
	bucket := (len(pts) + maxPoints - 1) / maxPoints
	out := make([]MetricPoint, 0, maxPoints)
	for i := 0; i < len(pts); i += bucket {
		end := i + bucket
		if end > len(pts) {
			end = len(pts)
		}
		slice := pts[i:end]
		maxLoss := 0
		sumRTT := 0
		cntRTT := 0
		maxRTT := 0
		state := slice[len(slice)-1].State
		for _, p := range slice {
			if p.LossPct > maxLoss {
				maxLoss = p.LossPct
			}
			if p.AvgRTTMs < 5000 {
				sumRTT += p.AvgRTTMs
				cntRTT++
				mr := p.MaxRTTMs
				if mr == 0 {
					mr = p.AvgRTTMs
				}
				if mr > maxRTT {
					maxRTT = mr
				}
			}
		}
		avgRTT := 9999
		if cntRTT > 0 {
			avgRTT = sumRTT / cntRTT
		} else {
			maxRTT = 9999
		}
		out = append(out, MetricPoint{
			Timestamp: slice[len(slice)-1].Timestamp,
			LossPct:   maxLoss,
			AvgRTTMs:  avgRTT,
			MaxRTTMs:  maxRTT,
			State:     state,
		})
	}
	return out
}

func (s *Store) FlushMetrics() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.metricsMu.RLock()
	if s.metricsSeq == s.flushedSeq {
		s.metricsMu.RUnlock()
		return nil
	}
	snapSeq := s.metricsSeq
	cp := make([]MetricPoint, len(s.metrics))
	copy(cp, s.metrics)
	s.metricsMu.RUnlock()

	data, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := WriteFileAtomicSync(s.metricsPath, data, 0600); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.flushedSeq = snapSeq
	s.metricsMu.Unlock()
	return nil
}

func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failure: " + err.Error())
	}
	return hex.EncodeToString(b)
}

const pbkdf2Iters = 100000

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

var dummyHash = "pbkdf2-sha256$100000$00112233445566778899aabbccddeeff$0000000000000000000000000000000000000000000000000000000000000000"

func DummyVerify(candidate string) {
	_ = VerifyPassword(dummyHash, candidate)
}

func HashPassword(password string) string {
	salt := RandomHex(16)
	dk := pbkdf2SHA256([]byte(password), []byte(salt), pbkdf2Iters, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iters, salt, hex.EncodeToString(dk))
}

func IsValidPasswordHash(stored string) bool {
	if strings.ContainsAny(stored, "\r\n\t ") || len(stored) > 256 {
		return false
	}
	if strings.HasPrefix(stored, "pbkdf2-sha256$") {
		parts := strings.SplitN(stored, "$", 4)
		if len(parts) != 4 || len(parts[2]) < 16 || len(parts[2]) > 128 || len(parts[3]) != 64 {
			return false
		}
		iters, err := strconv.Atoi(parts[1])
		if err != nil || iters < 10000 || iters > 600000 {
			return false
		}
		_, hErr := hex.DecodeString(parts[3])
		return hErr == nil
	}
	if strings.HasPrefix(stored, "pbkdf2$") {
		parts := strings.SplitN(stored, "$", 3)
		if len(parts) != 3 || len(parts[1]) < 16 || len(parts[1]) > 128 || len(parts[2]) != 64 {
			return false
		}
		_, hErr := hex.DecodeString(parts[2])
		return hErr == nil
	}
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 || len(parts[0]) < 16 || len(parts[0]) > 128 || len(parts[1]) != 64 {
		return false
	}
	_, hErr := hex.DecodeString(parts[1])
	return hErr == nil
}

func VerifyPassword(stored, candidate string) bool {
	if strings.HasPrefix(stored, "pbkdf2-sha256$") {
		parts := strings.SplitN(stored, "$", 4)
		if len(parts) != 4 {
			return false
		}
		iters, err := strconv.Atoi(parts[1])
		if err != nil || iters < 10000 || iters > 600000 {
			return false
		}
		dk := pbkdf2SHA256([]byte(candidate), []byte(parts[2]), iters, 32)
		expected := hex.EncodeToString(dk)
		return subtle.ConstantTimeCompare([]byte(parts[3]), []byte(expected)) == 1
	}
	if strings.HasPrefix(stored, "pbkdf2$") {
		parts := strings.SplitN(stored, "$", 3)
		if len(parts) != 3 {
			return false
		}
		dk := pbkdf2SHA256([]byte(candidate), []byte(parts[1]), pbkdf2Iters, 32)
		expected := hex.EncodeToString(dk)
		return subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) == 1
	}
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	salt := []byte(parts[0])
	buf := make([]byte, 0, 32+len(salt))
	h := sha256.Sum256([]byte(parts[0] + ":" + candidate))
	for i := 0; i < 65000; i++ {
		buf = append(buf[:0], h[:]...)
		buf = append(buf, salt...)
		h = sha256.Sum256(buf)
	}
	expected := hex.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) == 1
}

func EncryptAESGCM(plaintext []byte, passphrase string) (saltB64, nonceB64, cipherB64 string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", "", err
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, pbkdf2Iters, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(ct), nil
}

func DecryptAESGCM(saltB64, nonceB64, cipherB64, passphrase string) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("invalid backup salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, errors.New("invalid backup nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return nil, errors.New("invalid backup ciphertext")
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, pbkdf2Iters, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	return gcm.Open(nil, nonce, ct, nil)
}
