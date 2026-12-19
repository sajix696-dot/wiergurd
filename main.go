package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/master"
	"ww-game-panel/internal/netops"
	"ww-game-panel/internal/node"
	"ww-game-panel/internal/pairing"
)

var Version = "3.6.0-dev"

// prepWWInterface runs as waterwall.service ExecStartPost on reboot/crash recovery:
// acquires hook lock safely, sets ww0 MTU/txqueuelen, releases lock, then triggers wgtun0 if inactive.
func prepWWInterface(dataDir string) error {
	if netops.IsDeployLockHeld() {
		return nil
	}
	store, err := config.LoadReadOnly(dataDir, "")
	if err != nil {
		return nil
	}
	st := store.Snapshot()
	if !st.Tunnel.Deployed || st.Tunnel.Engine == "amneziawg" {
		return nil
	}
	dev := st.Tunnel.TunDev
	if dev == "" {
		dev = "ww0"
	}
	if err := netops.WaitForInterfaceAddr(dev, "", "", 15*time.Second); err != nil {
		return err
	}

	skip, unlock := netops.AcquireHookLock()
	if skip {
		return nil
	}
	if st.Tunnel.TunMTU >= 1280 {
		_, _ = netops.RunCmd(5*time.Second, "ip", "link", "set", "dev", dev, "up", "mtu", strconv.Itoa(st.Tunnel.TunMTU), "txqueuelen", "1000")
	}
	netops.ZeroAllRPFilters()

	innerDev := st.Tunnel.InnerWG.Dev
	if innerDev == "" {
		innerDev = "wgtun0"
	}
	unlock()

	innerSvc := "wg-quick@" + innerDev
	if st := netops.ServiceStatus(innerSvc); st != "active" && st != "activating" {
		_, _ = netops.RunCmd(15*time.Second, "systemctl", "start", "--no-block", innerSvc)
	}
	return nil
}

// applySavedRouting delegates directly to netops.ApplySavedRoutingHook (acquires lock ONCE — zero self-deadlock!).
func applySavedRouting(dataDir string) error {
	store, err := config.LoadReadOnly(dataDir, "")
	if err != nil {
		return nil
	}
	return netops.ApplySavedRoutingHook(store.Snapshot())
}

func main() {
	mode := flag.String("mode", "", "Run mode: master | node")
	dataDir := flag.String("data-dir", config.DefaultDataDir, "State & certificates directory")
	wwDir := flag.String("ww-dir", config.DefaultWWDir, "WaterWall binary & config directory")
	listen := flag.String("listen", "0.0.0.0:2096", "Master web panel listen address")
	basePath := flag.String("base-path", "/", "Secret URL prefix for Master panel (e.g. /p-a1b2c3)")
	masterTLS := flag.Bool("tls", true, "Serve Master panel over HTTPS with auto-generated TLS cert")
	trustProxy := flag.Bool("trust-proxy", false, "Trust X-Forwarded-For / X-Real-IP from local reverse proxies (Nginx/Caddy)")
	adminUser := flag.String("admin-user", "admin", "Initial Master admin username")
	initPassFile := flag.String("init-pass-file", "", "Ephemeral 0600 file containing initial admin password (deleted AFTER state.json fsync)")
	initMasterOnly := flag.Bool("init-master", false, "Initialize/update Master credentials from --init-pass-file and exit (safe one-shot installer hook)")
	nodePort := flag.Int("node-port", 8443, "HTTPS listen port for Node Agent")
	publicIP := flag.String("public-ip", "", "Override detected public IPv4")
	showToken := flag.Bool("print-token", false, "Print saved Node Pairing Token and exit")
	rotateNodeSecret := flag.Bool("rotate-node-secret", false, "Rotate Node Agent secret, save state, print new token and exit")
	applyRouting := flag.Bool("apply-routing", false, "Re-apply saved sysctl, PBR, NAT, CAKE & ipset rules (systemd hook)")
	prepWW := flag.Bool("prep-ww", false, "Wait for ww0 IPv4 and set MTU (waterwall.service ExecStartPost hook)")
	waitDev := flag.String("wait-dev", "", "Wait up to 15s for a network interface to get an IPv4 address and exit")
	showVer := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("ww-game-panel %s\n", Version)
		return
	}

	if *waitDev != "" {
		if err := netops.WaitForInterfaceAddr(*waitDev, "", "", 15*time.Second); err != nil {
			log.Fatalf("wait-dev failed: %v", err)
		}
		return
	}

	if *prepWW {
		if err := prepWWInterface(*dataDir); err != nil {
			log.Fatalf("prep-ww failed: %v", err)
		}
		return
	}

	if *applyRouting {
		if err := applySavedRouting(*dataDir); err != nil {
			log.Fatalf("apply-routing failed: %v", err)
		}
		return
	}

	if *showToken {
		roStore, err := config.LoadReadOnly(*dataDir, "")
		if err != nil {
			log.Fatalf("No Node pairing state found in %s: %v", *dataDir, err)
		}
		st := roStore.Snapshot()
		if st.Mode != "node" || st.NodeCertFP == "" {
			log.Fatal("No Node pairing state found. Run in --mode node first.")
		}
		tok, err := pairing.EncodeNodeToken(pairing.NodeTokenPayload{
			IP:           st.NodePublicIP,
			Port:         st.NodePort,
			Secret:       st.NodeSecret,
			CertFP:       st.NodeCertFP,
			WANInterface: st.NodeWAN,
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(tok)
		return
	}

	// Guard --rotate-node-secret BEFORE LoadOrInit so accidentally running it on a Master NEVER corrupts state.json!
	if *rotateNodeSecret {
		roStore, err := config.LoadReadOnly(*dataDir, "")
		if err != nil {
			log.Fatalf("No Node pairing state found in %s: %v", *dataDir, err)
		}
		roSt := roStore.Snapshot()
		if roSt.Mode != "node" || roSt.NodeCertFP == "" {
			log.Fatalf("Refusing to rotate node secret: server mode is %q (expected 'node').", roSt.Mode)
		}
		store, _, err := config.LoadOrInit(*dataDir, "")
		if err != nil {
			log.Fatalf("Failed loading node state: %v", err)
		}
		newSecret := config.RandomHex(32)
		if err := store.Update(func(s *config.State) error {
			if s.PrevNodeSecret == "" {
				s.PrevNodeSecret = s.NodeSecret
			}
			s.NodeSecret = newSecret
			return nil
		}); err != nil {
			log.Fatalf("Failed rotating node secret: %v", err)
		}
		fresh := store.Snapshot()
		tok, err := pairing.EncodeNodeToken(pairing.NodeTokenPayload{
			IP:           fresh.NodePublicIP,
			Port:         fresh.NodePort,
			Secret:       fresh.NodeSecret,
			CertFP:       fresh.NodeCertFP,
			WANInterface: fresh.NodeWAN,
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(tok)
		return
	}

	if *initMasterOnly {
		if !netops.ValidatePeerName(*adminUser) {
			log.Fatalf("Invalid --admin-user %q", *adminUser)
		}
		if *initPassFile == "" {
			log.Fatal("--init-master requires --init-pass-file")
		}
		b, rErr := os.ReadFile(*initPassFile)
		if rErr != nil {
			log.Fatalf("Failed reading --init-pass-file %s: %v", *initPassFile, rErr)
		}
		filePass := strings.TrimRight(string(b), "\r\n")
		if len(filePass) < 8 {
			log.Fatalf("--init-pass-file %s is shorter than 8 chars", *initPassFile)
		}
		store, _, err := config.LoadOrInit(*dataDir, "master")
		if err != nil {
			log.Fatalf("Failed loading state: %v", err)
		}
		hashed := config.HashPassword(filePass)
		if err := store.Update(func(s *config.State) error {
			s.Mode = "master"
			s.AdminUser = *adminUser
			s.PasswordHash = hashed
			if *publicIP != "" && netops.ValidateIPv4(*publicIP) && s.Tunnel.IranIP == "" {
				s.Tunnel.IranIP = *publicIP
			}
			return nil
		}); err != nil {
			log.Fatalf("Failed saving master credentials: %v", err)
		}
		_ = os.Remove(*initPassFile)
		log.Printf("[Master] Credentials securely committed for admin user %q.", *adminUser)
		return
	}

	store, isNew, err := config.LoadOrInit(*dataDir, *mode)
	if err != nil {
		log.Fatalf("Failed loading state: %v", err)
	}

	st := store.Snapshot()
	runMode := *mode
	if runMode == "" {
		runMode = st.Mode
	}
	if runMode != "master" && runMode != "node" {
		fmt.Fprintln(os.Stderr, "Usage: ww-game-panel --mode <master|node> [flags]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if runMode == "node" {
		ag := node.NewAgent(store, Version, *dataDir, *wwDir)
		if err := ag.Start(ctx, *nodePort, *publicIP); err != nil {
			log.Fatalf("Node agent error: %v", err)
		}
		return
	}

	if !netops.ValidatePeerName(*adminUser) {
		log.Fatalf("Invalid --admin-user %q (must be 2-32 ASCII alphanumeric/dash/underscore chars)", *adminUser)
	}

	var filePass string
	if *initPassFile != "" {
		b, rErr := os.ReadFile(*initPassFile)
		if rErr != nil {
			log.Fatalf("Failed reading --init-pass-file %s: %v", *initPassFile, rErr)
		}
		filePass = strings.TrimRight(string(b), "\r\n")
		if len(filePass) < 8 {
			log.Fatalf("--init-pass-file %s is empty or shorter than 8 chars", *initPassFile)
		}
	}

	if isNew || st.PasswordHash == "" {
		pass := filePass
		autoGenerated := false
		if pass == "" {
			pass = config.RandomHex(8)
			autoGenerated = true
		}
		hashed := config.HashPassword(pass)
		if err := store.Update(func(s *config.State) error {
			s.Mode = "master"
			s.AdminUser = *adminUser
			s.PasswordHash = hashed
			if *publicIP != "" && netops.ValidateIPv4(*publicIP) {
				s.Tunnel.IranIP = *publicIP
			}
			return nil
		}); err != nil {
			log.Fatalf("Failed initializing master credentials: %v", err)
		}
		if *initPassFile != "" {
			_ = os.Remove(*initPassFile)
			log.Printf("[Master] Initial credentials securely stored for admin user %q.", *adminUser)
		} else if autoGenerated {
			credPath := *dataDir + "/.initial_credentials"
			_ = config.WriteFileAtomicSync(credPath, []byte(fmt.Sprintf("user=%s\npass=%s\n", *adminUser, pass)), 0600)
			log.Printf("[Master] Auto-generated initial credentials written to %s (0600). Delete after reading.", credPath)
		}
	} else {
		needUpdate := false
		var hashed string
		if filePass != "" {
			hashed = config.HashPassword(filePass)
			needUpdate = true
		}
		// Never overwrite an admin-configured IranIP in state.json with a stale systemd --public-ip flag!
		if *publicIP != "" && netops.ValidateIPv4(*publicIP) && st.Tunnel.IranIP == "" {
			needUpdate = true
		}
		updateOK := true
		if needUpdate {
			if err := store.Update(func(s *config.State) error {
				if hashed != "" {
					s.AdminUser = *adminUser
					s.PasswordHash = hashed
				}
				if *publicIP != "" && netops.ValidateIPv4(*publicIP) && s.Tunnel.IranIP == "" {
					s.Tunnel.IranIP = *publicIP
				}
				return nil
			}); err != nil {
				updateOK = false
				if hashed != "" {
					log.Fatalf("Failed saving password from --init-pass-file: %v", err)
				}
				log.Printf("[Master] WARNING: failed updating state on boot (disk full/RO?): %v", err)
			}
		}
		if updateOK && *initPassFile != "" {
			_ = os.Remove(*initPassFile)
		}
	}

	srv := master.NewServer(store, *dataDir, *wwDir, *trustProxy)
	if err := srv.Start(ctx, *listen, *basePath, *masterTLS); err != nil {
		log.Fatalf("Master server error: %v", err)
	}
}
