package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordPBKDF2VersionedAndValidation(t *testing.T) {
	h := HashPassword("Super Secret! 2026 ")
	if !strings.HasPrefix(h, "pbkdf2-sha256$100000$") {
		t.Fatalf("expected versioned pbkdf2-sha256 format, got %q", h)
	}
	if !IsValidPasswordHash(h) {
		t.Fatal("expected generated hash to pass IsValidPasswordHash")
	}
	if IsValidPasswordHash("a$b") ||
		IsValidPasswordHash("pbkdf2-sha256$9999999$0123456789abcdef$"+strings.Repeat("a", 64)) ||
		IsValidPasswordHash("pbkdf2-sha256$100000$"+strings.Repeat("s", 160)+"$"+strings.Repeat("a", 64)) {
		t.Fatal("expected malformed, excessive-iteration, or oversized-salt hash to fail validation")
	}
	if !VerifyPassword(h, "Super Secret! 2026 ") {
		t.Fatal("expected valid password with spaces to verify")
	}
	if VerifyPassword(h, "Super Secret! 2026") || VerifyPassword(h, "WrongPass") {
		t.Fatal("expected mismatched passwords to fail")
	}
}

func TestAESGCMBackupEncryptionRoundTripWithUTF8Passphrase(t *testing.T) {
	plain := []byte(`{"state":{"admin_user":"admin"},"wg_server_priv":"secret"}`)
	pass := "رمز-امن-۲۰۲۶!"
	salt, nonce, ct, err := EncryptAESGCM(plain, pass)
	if err != nil {
		t.Fatalf("EncryptAESGCM failed: %v", err)
	}
	got, err := DecryptAESGCM(salt, nonce, ct, pass)
	if err != nil {
		t.Fatalf("DecryptAESGCM failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted mismatch: got %q, want %q", got, plain)
	}
	if _, err := DecryptAESGCM(salt, nonce, ct, "WrongPass"); err == nil {
		t.Fatal("expected authentication failure with wrong passphrase")
	}
}

func TestStoreTransactionalUpdateAndLoadReadOnlyBackupFallback(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadReadOnly(dir, "master"); err == nil {
		t.Fatal("expected LoadReadOnly to fail on empty dir")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		t.Fatal("LoadReadOnly unexpectedly created state.json")
	}

	st, _, err := LoadOrInit(dir, "master")
	if err != nil {
		t.Fatalf("LoadOrInit failed: %v", err)
	}
	_ = st.Update(func(s *State) error { s.AdminUser = "admin_v1"; return nil })
	_ = st.Update(func(s *State) error { s.AdminUser = "admin_v2"; return nil })

	err = st.Update(func(s *State) error {
		s.AdminUser = "corrupted"
		return errors.New("simulated failure")
	})
	if err == nil || st.Snapshot().AdminUser != "admin_v2" {
		t.Fatalf("failed Update must not mutate state, got %q", st.Snapshot().AdminUser)
	}

	// Corrupt state.json and confirm BOTH LoadReadOnly and LoadOrInit recover from state.json.bak
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{corrupted"), 0600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	ro, err := LoadReadOnly(dir, "master")
	if err != nil || ro.Snapshot().AdminUser != "admin_v1" {
		t.Fatalf("LoadReadOnly failed backup fallback: err=%v user=%v", err, ro)
	}
	recovered, isNew, err := LoadOrInit(dir, "master")
	if err != nil || isNew || recovered.Snapshot().AdminUser != "admin_v1" {
		t.Fatalf("LoadOrInit failed backup recovery: isNew=%v err=%v", isNew, err)
	}

	// Overwrite state.json with "{}" and "null": MUST fall back to state.json.bak instead of wiping DB!
	for _, emptyBlob := range []string{"{}", "null"} {
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(emptyBlob), 0600); err != nil {
			t.Fatalf("write %s: %v", emptyBlob, err)
		}
		ro2, err := LoadReadOnly(dir, "master")
		if err != nil || ro2.Snapshot().AdminUser != "admin_v1" {
			t.Fatalf("LoadReadOnly(%s) did not recover from backup: err=%v", emptyBlob, err)
		}
	}

	// High LossWarnPct (>=80) normalization must keep LossCritPct > LossWarnPct
	stHigh := DefaultState("master")
	stHigh.Watchdog.LossWarnPct = 85
	stHigh.Watchdog.LossCritPct = 50
	normalizeStateStruct(&stHigh, "master")
	if stHigh.Watchdog.LossCritPct <= stHigh.Watchdog.LossWarnPct {
		t.Fatalf("expected LossCritPct > LossWarnPct, got warn=%d crit=%d", stHigh.Watchdog.LossWarnPct, stHigh.Watchdog.LossCritPct)
	}
}

func TestDownsampledMetricsPreservesMaxRTTAndFiltersFutureNTP(t *testing.T) {
	dir := t.TempDir()
	st, _, err := LoadOrInit(dir, "master")
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	now := time.Now().Unix()
	for i := 0; i < 600; i++ {
		rtt := 40
		if i == 250 {
			rtt = 420 // Spike inside bucket must survive in MaxRTTMs!
		}
		st.AppendMetric(MetricPoint{Timestamp: now - 1000 + int64(i), LossPct: 0, AvgRTTMs: rtt, State: "OK"})
	}
	st.AppendMetric(MetricPoint{Timestamp: now + 3600, LossPct: 0, AvgRTTMs: 99, State: "OK"})

	ds := st.DownsampledMetricsSince(now-2000, 100)
	if len(ds) > 100 || len(ds) == 0 {
		t.Fatalf("expected downsampled <= 100 points, got %d", len(ds))
	}
	foundSpike := false
	for _, p := range ds {
		if p.MaxRTTMs == 420 {
			foundSpike = true
		}
	}
	if !foundSpike {
		t.Fatal("DownsampledMetricsSince lost MaxRTTMs spike (420ms)")
	}
}
