package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ihub-plugin-rclone/kit"
)

const (
	tickSeconds         = 15
	mountTableTTL       = 1 * time.Second
	probeEverySeconds   = 60
	warmupSeconds       = 60
	probeTimeoutSeconds = 15
	probeStuckSeconds   = 30
	probeWaitSeconds    = 5
	maxNames            = 12
	vfsCacheMode        = "writes"
	daemonWait          = "3s"
)

type rcloneError struct {
	Message string
	Hint    string
}

func (e *rcloneError) Error() string { return e.Message }

type mountMeta struct {
	Source string
	Opts   string
}

type probeEntry struct {
	started time.Time
	at      string
	done    chan struct{}
}

type engine struct {
	stateMu  sync.Mutex
	state    map[string]map[string]any
	stampNs  int64
	stampSz  int64
	hasStamp bool

	probeMu sync.Mutex
	probing map[string]*probeEntry

	tableMu    sync.Mutex
	tableCache map[string]mountMeta
	tableAt    time.Time
	hasTable   bool

	watchMu      sync.Mutex
	watchRunning bool

	// Test hooks (nil in production): override mount-table listing and umount syscall wrapper.
	testMountTableFn func() (string, error)
	testUmountFn     func(point string) (code int, err error)
}

func newEngine() *engine {
	return &engine{probing: map[string]*probeEntry{}}
}

var engineSingleton = newEngine()

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") || p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func statePath() string { return pluginDataPath("rclone.state.json") }

func configPath() string {
	if env := strings.TrimSpace(os.Getenv("RCLONE_CONFIG")); env != "" {
		return expandHome(env)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "rclone", "rclone.conf")
}

func defaultMountpoint(name string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, name)
}

func nowStr() string { return time.Now().Format("2006-01-02 15:04:05") }

func secondsSince(stamp string) float64 {
	if strings.TrimSpace(stamp) == "" {
		return 1e9
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", stamp, time.Local)
	if err != nil {
		return 1e9
	}
	d := time.Since(t).Seconds()
	if d < 0 {
		return 0
	}
	return d
}

func anyInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		return i, err == nil
	default:
		return 0, false
	}
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

func boolOf(v any) bool {
	b, _ := v.(bool)
	return b
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+8)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------- state file

func (e *engine) loadStateLocked() map[string]map[string]any {
	path := statePath()
	var ns, sz int64
	if fi, err := os.Stat(path); err == nil {
		ns, sz = fi.ModTime().UnixNano(), fi.Size()
	}
	if e.state != nil && e.hasStamp && e.stampNs == ns && e.stampSz == sz {
		return e.state
	}
	mounts := map[string]map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		var doc struct {
			Mounts map[string]map[string]any `json:"mounts"`
		}
		if json.Unmarshal(raw, &doc) == nil && doc.Mounts != nil {
			mounts = doc.Mounts
		}
	}
	e.state = mounts
	e.stampNs, e.stampSz, e.hasStamp = ns, sz, true
	return e.state
}

func (e *engine) saveStateLocked() {
	st := e.loadStateLocked()
	raw, err := json.MarshalIndent(map[string]any{"version": 1, "mounts": st}, "", "  ")
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_ = kit.WriteFileAtomic(statePath(), raw, 0o644)
	if fi, err := os.Stat(statePath()); err == nil {
		e.stampNs, e.stampSz, e.hasStamp = fi.ModTime().UnixNano(), fi.Size(), true
	}
}

func (e *engine) recordFor(name, locale string) (map[string]any, *rcloneError) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.loadStateLocked()
	rec, ok := st[name]
	if !ok {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.no_record", map[string]any{"name": name}),
			Hint:    tr(locale, "cli.rclone.no_record_hint", nil),
		}
	}
	return rec, nil
}

func recordPoint(rec map[string]any) string {
	if s := strOf(rec["mountpoint_resolved"]); s != "" {
		return s
	}
	return strOf(rec["mountpoint"])
}

// ---------------------------------------------------------------- rclone config & binary

func executableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func rcloneBin() string {
	for _, env := range []string{"IHUB_RCLONE_PATH", "RCLONE_BIN", "RCLONE_PATH"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" && executableFile(expandHome(v)) {
			return expandHome(v)
		}
	}
	if found, err := exec.LookPath("rclone"); err == nil && found != "" {
		return found
	}
	home, _ := os.UserHomeDir()
	for _, cand := range []string{
		"/opt/homebrew/bin/rclone",
		"/usr/local/bin/rclone",
		filepath.Join(home, ".local", "bin", "rclone"),
		filepath.Join(home, ".cargo", "bin", "rclone"),
	} {
		if executableFile(cand) {
			return cand
		}
	}
	return ""
}

func rcloneVersion() string {
	bin := rcloneBin()
	if bin == "" {
		return ""
	}
	out, _, _, err := runCommand(5*time.Second, nil, bin, "version")
	if err != nil {
		return ""
	}
	lines := strings.Split(out, "\n")
	if len(lines) == 0 {
		return ""
	}
	return strings.TrimSpace(lines[0])
}

type iniConfig struct {
	sections map[string]map[string]string
	order    []string
}

func readINI(path string, locale string) (*iniConfig, *rcloneError) {
	cfg := &iniConfig{sections: map[string]map[string]string{}, order: []string{}}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.config_unreadable", map[string]any{"error": err.Error()}),
			Hint:    tr(locale, "cli.rclone.config_unreadable_hint", map[string]any{"path": path}),
		}
	}
	cur := ""
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			name := strings.TrimSpace(t[1 : len(t)-1])
			cur = name
			if _, exists := cfg.sections[name]; !exists {
				cfg.sections[name] = map[string]string{}
				cfg.order = append(cfg.order, name)
			}
			continue
		}
		if cur == "" {
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok {
			cfg.sections[cur][strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return cfg, nil
}

func sectionFor(name, locale string) (map[string]string, *rcloneError) {
	cfg, rerr := readINI(configPath(), locale)
	if rerr != nil {
		return nil, rerr
	}
	sec, ok := cfg.sections[name]
	if !ok {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.no_such_remote", map[string]any{"name": name}),
			Hint:    tr(locale, "cli.rclone.no_such_remote_hint", nil),
		}
	}
	return sec, nil
}

type remoteRow struct {
	Name           string
	Type           string
	Encrypted      bool
	NeedsPassword  bool
	NeedsPassword2 bool
	Target         string
	StoredSecret   bool
}

func readRemotes(locale string) ([]remoteRow, *rcloneError) {
	cfg, rerr := readINI(configPath(), locale)
	if rerr != nil {
		return nil, rerr
	}
	rows := make([]remoteRow, 0, len(cfg.order))
	for _, name := range cfg.order {
		sec := cfg.sections[name]
		kind := sec["type"]
		typ := kind
		if typ == "" {
			typ = tr(locale, "cli.rclone.no_type", nil)
		}
		target := sec["remote"]
		if target == "" {
			target = sec["host"]
		}
		if target == "" {
			target = sec["provider"]
		}
		_, hasPass := sec["password"]
		_, hasPass2 := sec["password2"]
		_, hasPassWord := sec["pass"]
		_, hasSecretKey := sec["secret_access_key"]
		_, hasKeyFile := sec["key_file"]
		rows = append(rows, remoteRow{
			Name:           name,
			Type:           typ,
			Encrypted:      kind == "crypt",
			NeedsPassword:  kind == "crypt" && sec["password"] == "",
			NeedsPassword2: kind == "crypt" && sec["password2"] == "",
			Target:         target,
			StoredSecret:   hasPass || hasPass2 || hasPassWord || hasSecretKey || hasKeyFile,
		})
	}
	return rows, nil
}

func passwordKey(name, locale string) (string, *rcloneError) {
	sec, rerr := sectionFor(name, locale)
	if rerr != nil {
		return "", rerr
	}
	if _, ok := sec["password"]; ok {
		return "password", nil
	}
	if _, ok := sec["password2"]; ok {
		return "password", nil
	}
	if _, ok := sec["pass"]; ok {
		return "pass", nil
	}
	if sec["type"] == "crypt" {
		return "password", nil
	}
	return "pass", nil
}

var nonAlnumRe = regexp.MustCompile(`[^A-Z0-9]`)

func passwordEnvName(name, key string) string {
	safe := nonAlnumRe.ReplaceAllString(strings.ToUpper(name), "_")
	return "RCLONE_CONFIG_" + safe + "_" + strings.ToUpper(key)
}

// ---------------------------------------------------------------- subprocess helpers

func runCommand(timeout time.Duration, env []string, name string, args ...string) (stdout, stderr string, code int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = env
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return outBuf.String(), errBuf.String(), -1, errTimeout
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return outBuf.String(), errBuf.String(), ee.ExitCode(), nil
		}
		return outBuf.String(), errBuf.String(), -1, err
	}
	return outBuf.String(), errBuf.String(), 0, nil
}

var errTimeout = errors.New("timeout")

func cleanEnv() []string {
	return []string{
		"HOME=" + os.Getenv("HOME"),
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin",
		"LC_ALL=C",
	}
}

func augmentedEnv(binDir string) []string {
	env := os.Environ()
	hasPath := false
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			extra := "/usr/local/bin:/opt/homebrew/bin:/usr/sbin:/sbin"
			if binDir != "" {
				extra = binDir + ":" + extra
			}
			env[i] = "PATH=" + kv[5:] + ":" + extra
			hasPath = true
		}
	}
	if !hasPath {
		env = append(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin")
	}
	return env
}

func findSysBin(name string, fallback string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if executableFile(fallback) {
		return fallback
	}
	return name
}

// ---------------------------------------------------------------- mount table & processes

var mountLineRe = regexp.MustCompile(`^(.+?) on (.+?) \(([^)]*)\)\s*$`)

func (e *engine) mountTable(force bool) map[string]mountMeta {
	e.tableMu.Lock()
	if !force && e.hasTable && time.Since(e.tableAt) < mountTableTTL {
		out := e.tableCache
		e.tableMu.Unlock()
		return out
	}
	e.tableMu.Unlock()

	out := map[string]mountMeta{}
	var stdout string
	var err error
	if e.testMountTableFn != nil {
		stdout, err = e.testMountTableFn()
	} else {
		mountBin := findSysBin("mount", "/sbin/mount")
		stdout, _, _, err = runCommand(10*time.Second, cleanEnv(), mountBin)
	}
	if err == nil {
		for _, line := range strings.Split(stdout, "\n") {
			m := mountLineRe.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			point := strings.TrimRight(m[2], "/")
			if point == "" {
				point = "/"
			}
			out[point] = mountMeta{Source: m[1], Opts: m[3]}
		}
	}

	e.tableMu.Lock()
	e.tableCache = out
	e.tableAt = time.Now()
	e.hasTable = true
	e.tableMu.Unlock()
	return out
}

func normPoint(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func isMountedIn(point string, table map[string]mountMeta) bool {
	_, ok := table[normPoint(point)]
	return ok
}

func resolveDir(p string) string {
	resolved, err := filepath.EvalSymlinks(p)
	if err == nil {
		return resolved
	}
	return normPoint(p)
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func rcloneMountPids(remote, point string) []int {
	stdout, _, _, err := runCommand(10*time.Second, cleanEnv(), "/bin/ps", "-axo", "pid=,command=")
	if err != nil || strings.TrimSpace(stdout) == "" {
		stdout, _, _, _ = runCommand(10*time.Second, cleanEnv(), "/usr/bin/pgrep", "-fl", "rclone")
	}
	pattern := regexp.MustCompile(`(?:^|[/\s])rclone\s+mount\s+` + regexp.QuoteMeta(remote) + `:`)
	var matched, exact []int
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(raw)
		pidStr, cmd, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
		if err != nil || !pattern.MatchString(strings.TrimSpace(cmd)) {
			continue
		}
		matched = append(matched, pid)
		if point != "" && strings.Contains(line, point) {
			exact = append(exact, pid)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return matched
}

// ---------------------------------------------------------------- directory read & probes

const probeScript = `ls -A -p "$1" | head -n "$2"
printf '%s\n' '===ihub-counts'
ls -A -p "$1" | awk '{ if (substr($0, length($0), 1) == "/") d++; else f++ } END { printf "%d %d\n", d+0, f+0 }'
printf '%s\n' '===ihub-df'
df -k "$1" 2>&1 | tail -n 1
`

func emptyProbePayload(errMsg, at string) map[string]any {
	return map[string]any{
		"ok": false, "names": []string{}, "files": 0, "dirs": 0,
		"total": nil, "free": nil, "error": errMsg, "at": at, "took_ms": 0,
	}
}

func (e *engine) readDirOnce(point string, timeoutSec int, locale string) map[string]any {
	timeout := time.Duration(timeoutSec) * time.Second
	sh := findSysBin("sh", "/bin/sh")
	stdout, stderr, _, err := runCommand(timeout, cleanEnv(), sh, "-c", probeScript, "ihub-probe", point, strconv.Itoa(maxNames))
	if err != nil {
		return nil
	}
	if !strings.Contains(stdout, "===ihub-counts") {
		lines := strings.Split(strings.TrimSpace(stderr), "\n")
		tail := ""
		if len(lines) > 0 {
			tail = lines[len(lines)-1]
		}
		// read_no_result fallback needs locale from default host; read message via helper below.
		return map[string]any{
			"ok": false, "names": []string{}, "files": 0, "dirs": 0, "total": nil, "free": nil,
			"error": firstNonEmptyStr(tail, tr(locale, "cli.rclone.read_no_result", nil)),
		}
	}
	parts := strings.SplitN(stdout, "===ihub-counts", 2)
	rest := parts[1]
	restParts := strings.SplitN(rest, "===ihub-df", 2)
	namesRaw := parts[0]
	countStr := restParts[0]
	dfStr := ""
	if len(restParts) > 1 {
		dfStr = restParts[1]
	}

	var names []string
	for _, l := range strings.Split(namesRaw, "\n") {
		if strings.TrimSpace(l) != "" {
			names = append(names, l)
		}
	}
	dirs, files := 0, 0
	clines := strings.Split(strings.TrimSpace(countStr), "\n")
	cfields := strings.Fields(clines[len(clines)-1])
	if len(cfields) >= 2 {
		dirs, _ = strconv.Atoi(cfields[0])
		files, _ = strconv.Atoi(cfields[1])
	}
	var total, free any
	dflines := strings.Split(strings.TrimSpace(dfStr), "\n")
	dfields := strings.Fields(dflines[len(dflines)-1])
	if len(dfields) >= 4 {
		tk, e1 := strconv.ParseInt(dfields[1], 10, 64)
		fk, e2 := strconv.ParseInt(dfields[3], 10, 64)
		if e1 == nil && e2 == nil {
			total, free = tk*1024, fk*1024
		}
	}
	trimmed := []string{}
	for i, n := range names {
		if i >= maxNames {
			break
		}
		trimmed = append(trimmed, strings.TrimRight(n, "/"))
	}
	return map[string]any{
		"ok": true, "names": trimmed, "files": files, "dirs": dirs, "total": total, "free": free,
	}
}

func (e *engine) readDirBounded(point string, perReadTimeout, budgetSec int, locale string) (map[string]any, bool) {
	ch := make(chan map[string]any, 1)
	go func() {
		res := e.readDirOnce(point, perReadTimeout, locale)
		ch <- res
	}()
	select {
	case res := <-ch:
		return res, false
	case <-time.After(time.Duration(budgetSec) * time.Second):
		return nil, true
	}
}

func ageSeconds(rec map[string]any) float64 {
	return secondsSince(strOf(rec["started_at"]))
}

func (e *engine) probeRuntime(name string) map[string]any {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	entry := e.probing[name]
	if entry == nil {
		return nil
	}
	select {
	case <-entry.done:
		return nil
	default:
	}
	secs := math.Round(time.Since(entry.started).Seconds()*10) / 10
	stuck := secs > probeStuckSeconds
	return map[string]any{"running": true, "seconds": secs, "stuck": stuck, "started": entry.at}
}

func (e *engine) writeProbeResult(name string, payload map[string]any, warming bool) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.loadStateLocked()
	item, ok := st[name]
	if !ok {
		return
	}
	item["probed_at"] = payload["at"]
	item["probe"] = payload
	if boolOf(payload["ok"]) {
		item["probe_fails"] = 0
	} else if !warming {
		fails, _ := anyInt(item["probe_fails"])
		item["probe_fails"] = fails + 1
	}
	e.saveStateLocked()
}

func (e *engine) probeBody(name, locale string, entry *probeEntry) {
	e.probeMu.Lock()
	current := e.probing[name] == entry
	e.probeMu.Unlock()
	if !current {
		return
	}
	rec, rerr := e.recordFor(name, locale)
	if rerr != nil {
		return
	}
	point := recordPoint(rec)
	warming := ageSeconds(rec) < warmupSeconds
	if !isMountedIn(point, e.mountTable(true)) {
		p := emptyProbePayload(tr(locale, "cli.rclone.not_mounted_before_probe", map[string]any{"name": name}), nowStr())
		e.writeProbeResult(name, p, warming)
		return
	}
	start := time.Now()
	payload := e.readDirOnce(point, probeTimeoutSeconds, locale)
	if payload == nil {
		payload = map[string]any{
			"ok": false, "names": []string{}, "files": 0, "dirs": 0, "total": nil, "free": nil,
			"error":   tr(locale, "cli.rclone.read_timeout", map[string]any{"point": point, "seconds": probeTimeoutSeconds}),
			"at":      nowStr(),
			"took_ms": time.Since(start).Milliseconds(),
			"warming": warming,
		}
		if warming {
			payload["hint"] = tr(locale, "cli.rclone.warmup_hint", map[string]any{"seconds": int(ageSeconds(rec))})
		} else {
			payload["hint"] = tr(locale, "cli.rclone.unreadable_hint", nil)
		}
	} else {
		payload["took_ms"] = time.Since(start).Milliseconds()
		payload["at"] = nowStr()
		if _, exists := payload["warming"]; !exists {
			payload["warming"] = warming
		}
	}
	e.probeMu.Lock()
	current = e.probing[name] == entry
	e.probeMu.Unlock()
	if current {
		e.writeProbeResult(name, payload, warming)
	}
}

func (e *engine) startProbe(name, locale string) map[string]any {
	e.probeMu.Lock()
	if entry := e.probing[name]; entry != nil {
		select {
		case <-entry.done:
		default:
			secs := math.Round(time.Since(entry.started).Seconds()*10) / 10
			at := entry.at
			e.probeMu.Unlock()
			return map[string]any{"running": true, "seconds": secs, "stuck": secs > probeStuckSeconds, "started": at}
		}
	}
	entry := &probeEntry{started: time.Now(), at: nowStr(), done: make(chan struct{})}
	e.probing[name] = entry
	e.probeMu.Unlock()

	go func() {
		defer close(entry.done)
		defer func() { _ = recover() }()
		e.probeBody(name, locale, entry)
	}()
	return map[string]any{"running": true, "seconds": 0.0, "stuck": false, "started": entry.at}
}

func (e *engine) forgetProbe(name string) {
	e.probeMu.Lock()
	delete(e.probing, name)
	e.probeMu.Unlock()
}

func (e *engine) cachedProbe(name string) map[string]any {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.loadStateLocked()
	rec, ok := st[name]
	if !ok {
		return nil
	}
	p, _ := rec["probe"].(map[string]any)
	if p == nil {
		return nil
	}
	out := copyMap(p)
	if strOf(out["at"]) == "" {
		out["at"] = rec["probed_at"]
	}
	return out
}

func (e *engine) probe(name, locale string) (map[string]any, *rcloneError) {
	if _, rerr := e.recordFor(name, locale); rerr != nil {
		return nil, rerr
	}
	e.startProbe(name, locale)
	e.probeMu.Lock()
	entry := e.probing[name]
	e.probeMu.Unlock()
	if entry != nil {
		select {
		case <-entry.done:
		case <-time.After(time.Duration(probeWaitSeconds) * time.Second):
		}
	}
	runtime := e.probeRuntime(name)
	payload := e.cachedProbe(name)
	if runtime != nil {
		secs := runtime["seconds"]
		note := tr(locale, "cli.rclone.probe_running", map[string]any{"seconds": secs})
		if boolOf(runtime["stuck"]) {
			note += tr(locale, "cli.rclone.probe_running_stuck", nil)
		}
		if payload == nil {
			out := emptyProbePayload(note, nowStr())
			out["running"] = true
			out["stuck_seconds"] = secs
			return out, nil
		}
		out := copyMap(payload)
		out["running"] = true
		out["stuck_seconds"] = secs
		out["note"] = note
		return out, nil
	}
	if payload == nil {
		return emptyProbePayload(tr(locale, "cli.rclone.not_probed_yet", nil), nowStr()), nil
	}
	return payload, nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func pluginDataPath(fileName string) string {
	dir := strings.TrimSpace(os.Getenv("IHUB_DATA_DIR"))
	if dir == "" {
		dir = filepath.Join(kit.ConfigRoot(), "data", "rclone")
	}
	target := filepath.Join(dir, fileName)
	if _, err := os.Stat(target); os.IsNotExist(err) {
		legacy := filepath.Join(kit.ConfigRoot(), fileName)
		if fi, lerr := os.Stat(legacy); lerr == nil && !fi.IsDir() {
			if os.MkdirAll(filepath.Dir(target), 0o755) == nil {
				_ = os.Rename(legacy, target)
			}
		}
	}
	return target
}
