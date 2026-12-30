package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestObscureRevealAndRealRcloneCompat(t *testing.T) {
	for _, s := range []string{"hello world", "密码 with spaces !@#$%^&*()", "a"} {
		ob := Obscure(s)
		got, err := Reveal(ob)
		if err != nil || got != s {
			t.Fatalf("roundtrip failed for %q: got %q err=%v", s, got, err)
		}
	}
	bin := rcloneBin()
	if bin == "" {
		t.Skip("rclone binary not installed")
	}
	plain := "RcloneCompatPass-世界-42"
	ob := Obscure(plain)
	out, err := exec.Command(bin, "reveal", ob).CombinedOutput()
	if err != nil {
		t.Fatalf("real rclone reveal failed: %v %s", err, out)
	}
	if strings.TrimSpace(string(out)) != plain {
		t.Fatalf("real rclone disagrees with Go obscure: got %q want %q", strings.TrimSpace(string(out)), plain)
	}
}

func TestExtraArgsGateAndShellSplit(t *testing.T) {
	okArgs, rerr := splitExtraArgs(`--vfs-cache-mode full --dir-cache-time "10s" --allow-non-empty`, "zh-CN")
	if rerr != nil || len(okArgs) != 5 || okArgs[3] != "10s" {
		t.Fatalf("valid extra args rejected: %v %v", okArgs, rerr)
	}
	for _, bad := range []string{
		`--password secret`,
		`--password-command "pass show x"`,
		`--config=/tmp/other.conf`,
		`--daemon`,
		`--volname evil`,
		`--rc`,
		`unexpectedPositional`,
		`--flag "unclosed`,
	} {
		if _, rerr := splitExtraArgs(bad, "zh-CN"); rerr == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

// fakeRcloneScript simulates rclone version/lsf/mount and records env/argv evidence for assertions.
const fakeRcloneScript = `#!/bin/sh
LOGDIR="{{LOGDIR}}"
cmd="$1"
shift
if [ "$cmd" = "version" ]; then
  echo "rclone v1.74.3-test"
  exit 0
fi
if [ "$cmd" = "lsf" ]; then
  printf '%s\n' "$*" >> "$LOGDIR/lsf_argv.txt"
  env | grep '^RCLONE_CONFIG_' >> "$LOGDIR/lsf_env.txt" || true
  case "$1" in
    BadCrypt:)
      echo "NOTICE: Skipping undecryptable file name: bad PKCS#7 padding" >&2
      exit 0
      ;;
  esac
  printf 'Library/\nNotes/\n'
  exit 0
fi
if [ "$cmd" = "mount" ]; then
  point="$2"
  printf '%s\n' "$*" >> "$LOGDIR/mount_argv.txt"
  mkdir -p "$point"
  phys=$(cd "$point" && pwd -P)
  echo hello > "$phys/hello.txt"
  echo "fuse-t:/Vault on $phys (fuse-t,nodev,nosuid)" >> "$LOGDIR/mounts.txt"
  exit 0
fi
exit 0
`

func setupFakeEngine(t *testing.T) (*engine, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("IHUB_CONFIG_DIR", root)
	logDir := filepath.Join(root, "logs")
	_ = os.MkdirAll(logDir, 0o755)
	binDir := filepath.Join(root, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	binPath := filepath.Join(binDir, "rclone")
	script := strings.ReplaceAll(fakeRcloneScript, "{{LOGDIR}}", logDir)
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IHUB_RCLONE_PATH", binPath)

	rcloneConf := filepath.Join(root, "rclone.conf")
	confText := "[Vault]\ntype = crypt\nremote = gen8:Volumes/Vault\n\n[BadCrypt]\ntype = crypt\nremote = gen8:Bad\n\n[Plain]\ntype = smb\nhost = 192.168.1.20\n"
	if err := os.WriteFile(rcloneConf, []byte(confText), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RCLONE_CONFIG", rcloneConf)

	mountTableFile := filepath.Join(logDir, "mounts.txt")
	_ = os.WriteFile(mountTableFile, nil, 0o644)

	eng := newEngine()
	eng.testMountTableFn = func() (string, error) {
		b, err := os.ReadFile(mountTableFile)
		return string(b), err
	}
	eng.testUmountFn = func(point string) (int, error) {
		raw, _ := os.ReadFile(mountTableFile)
		kept := []string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if strings.Contains(line, " on "+normPoint(resolveDir(point))+" (") || strings.Contains(line, " on "+point+" (") {
				continue
			}
			kept = append(kept, line)
		}
		_ = os.WriteFile(mountTableFile, []byte(strings.Join(kept, "\n")+func() string {
			if len(kept) > 0 {
				return "\n"
			}
			return ""
		}()), 0o644)
		return 0, nil
	}
	return eng, logDir, root
}

func TestFullMountPreflightPasswordAndUmountLifecycle(t *testing.T) {
	eng, logDir, _ := setupFakeEngine(t)
	mountDir := filepath.Join(t.TempDir(), "vault-mnt")

	// 1. Remote summary reports crypt needs_password and no stored secret.
	remotes, rerr := readRemotes("zh-CN")
	if rerr != nil || len(remotes) != 3 {
		t.Fatalf("remotes parse failed: %+v %v", remotes, rerr)
	}
	if !remotes[0].Encrypted || !remotes[0].NeedsPassword || remotes[0].StoredSecret {
		t.Fatalf("unexpected Vault remote row: %+v", remotes[0])
	}

	// 2. Mount with plaintext password: preflight must obscure via env, never argv.
	plainPw := "MyPlainVaultSecret!99"
	rec, rerr := eng.mount("Vault", mountDir, plainPw, "", false, false, nil, "zh-CN")
	if rerr != nil {
		t.Fatalf("mount failed: %+v", rerr)
	}
	if rec["readable"] != true || rec["mountpoint"] != mountDir {
		t.Fatalf("unexpected mount record: %+v", rec)
	}

	mArgv, _ := os.ReadFile(filepath.Join(logDir, "mount_argv.txt"))
	lArgv, _ := os.ReadFile(filepath.Join(logDir, "lsf_argv.txt"))
	if strings.Contains(string(mArgv)+string(lArgv), plainPw) {
		t.Fatalf("plaintext password leaked into argv: %s %s", mArgv, lArgv)
	}
	envLog, _ := os.ReadFile(filepath.Join(logDir, "lsf_env.txt"))
	foundEnv := false
	for _, line := range strings.Split(strings.TrimSpace(string(envLog)), "\n") {
		if strings.HasPrefix(line, "RCLONE_CONFIG_VAULT_PASSWORD=") {
			obVal := strings.TrimPrefix(line, "RCLONE_CONFIG_VAULT_PASSWORD=")
			revealed, err := Reveal(obVal)
			if err == nil && revealed == plainPw {
				foundEnv = true
			}
		}
	}
	if !foundEnv {
		t.Fatalf("obscured password env var not found or not matching plaintext: %s", envLog)
	}

	// 3. Mounted status reflects live mount table.
	st := eng.status(false, "zh-CN")
	if len(st["mounts"].([]map[string]any)) != 1 {
		t.Fatalf("expected 1 mount in status: %+v", st["mounts"])
	}
	stText, sumText, _ := eng.cell("zh-CN")
	if stText != "ok" || sumText == "" {
		t.Fatalf("expected ok cell summary for mounted vault, got %s %s", stText, sumText)
	}

	// 4. Umount removes from mount table and deletes record.
	res, rerr := eng.umount("Vault", "zh-CN")
	if rerr != nil {
		t.Fatalf("umount failed: %+v", rerr)
	}
	if res["mounted"] != false {
		t.Fatalf("unexpected umount result: %+v", res)
	}
	if _, rerr := eng.recordFor("Vault", "zh-CN"); rerr == nil {
		t.Fatal("record should be gone after umount")
	}

	// 5. Wrong password blocked at preflight (mount must NOT happen).
	beforeM, _ := os.ReadFile(filepath.Join(logDir, "mount_argv.txt"))
	_, rerr = eng.mount("BadCrypt", filepath.Join(t.TempDir(), "bad"), "wrong-pw", "", false, false, nil, "zh-CN")
	if rerr == nil || rerr.Message != tr("zh-CN", "cli.rclone.wrong_password", map[string]any{"name": "BadCrypt"}) {
		t.Fatalf("expected wrong_password preflight error, got %+v", rerr)
	}
	afterM, _ := os.ReadFile(filepath.Join(logDir, "mount_argv.txt"))
	if string(beforeM) != string(afterM) {
		t.Fatal("mount command ran despite preflight password failure")
	}

	// 6. Password required check for crypt without password.
	_, rerr = eng.mount("Vault", filepath.Join(t.TempDir(), "v2"), "", "", false, false, nil, "zh-CN")
	if rerr == nil {
		t.Fatal("expected password_required_mount error")
	}
}

func TestHandlerAndWallTileShape(t *testing.T) {
	_, _, _ = setupFakeEngine(t)
	mux := NewHandler()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rclone?locale=zh-CN", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("GET /api/rclone failed: %d %s", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/tile/cells", nil))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"rclone.mounts"`) {
		t.Fatalf("/tile/cells missing rclone.mounts: %s", rec2.Body.String())
	}
}
