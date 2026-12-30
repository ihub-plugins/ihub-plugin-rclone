package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"ihub-plugin-rclone/kit"
)

const (
	mountExtraMaxArgs = 32
	mountExtraMaxLen  = 200
)

var mountExtraDeny = []string{"--password", "--config", "--daemon", "--volname", "--rc"}

func varsOf(kv ...any) map[string]any {
	m := make(map[string]any, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		k, _ := kv[i].(string)
		m[k] = kv[i+1]
	}
	return m
}

// ---------------------------------------------------------------- extra args gate

// shellSplit splits an extra-args line with shell-like single/double quote rules (no execution).
func shellSplit(text string) ([]string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return []string{}, nil
	}
	out := []string{}
	cur := strings.Builder{}
	inToken := false
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote == 0 {
			switch {
			case c == ' ' || c == '\t' || c == '\n':
				if inToken {
					out = append(out, cur.String())
					cur.Reset()
					inToken = false
				}
			case c == '\'' || c == '"':
				quote = c
				inToken = true
			case c == '\\':
				if i+1 >= len(text) {
					return nil, errQuoteUnbalanced
				}
				i++
				cur.WriteByte(text[i])
				inToken = true
			default:
				cur.WriteByte(c)
				inToken = true
			}
		} else if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		} else {
			if c == '"' {
				quote = 0
			} else if c == '\\' {
				if i+1 >= len(text) {
					return nil, errQuoteUnbalanced
				}
				next := text[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					cur.WriteByte(next)
					i++
				} else {
					cur.WriteByte(c)
				}
			} else {
				cur.WriteByte(c)
			}
		}
	}
	if quote != 0 {
		return nil, errQuoteUnbalanced
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, nil
}

var errQuoteUnbalanced = &rcloneError{Message: "unbalanced quotes", Hint: ""}

func checkExtraArgs(args []string, locale string) ([]string, *rcloneError) {
	if len(args) > mountExtraMaxArgs {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.extra_too_many", varsOf("count", len(args), "max", mountExtraMaxArgs)),
			Hint:    tr(locale, "cli.rclone.extra_too_many_hint", nil),
		}
	}
	for i, arg := range args {
		if len([]rune(arg)) > mountExtraMaxLen {
			return nil, &rcloneError{
				Message: tr(locale, "cli.rclone.extra_too_long", varsOf("count", len([]rune(arg)), "arg", string([]rune(arg)[:40]))),
				Hint:    tr(locale, "cli.rclone.extra_too_long_hint", nil),
			}
		}
		if !strings.HasPrefix(arg, "-") {
			if i == 0 || !strings.HasPrefix(args[i-1], "-") {
				return nil, &rcloneError{
					Message: tr(locale, "cli.rclone.extra_positional", varsOf("arg", arg)),
					Hint:    tr(locale, "cli.rclone.extra_positional_hint", nil),
				}
			}
			continue
		}
		for _, bad := range mountExtraDeny {
			if arg == bad || strings.HasPrefix(arg, bad+"=") || strings.HasPrefix(arg, bad+"-") {
				return nil, &rcloneError{
					Message: tr(locale, "cli.rclone.extra_denied", varsOf("flag", bad, "arg", arg)),
					Hint:    tr(locale, "cli.rclone.extra_denied_hint", nil),
				}
			}
		}
	}
	if args == nil {
		return []string{}, nil
	}
	return args, nil
}

func splitExtraArgs(text, locale string) ([]string, *rcloneError) {
	parts, err := shellSplit(text)
	if err != nil {
		msg := err.Error()
		if re, ok := err.(*rcloneError); ok {
			msg = re.Message
		}
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.extra_unparsable", varsOf("error", msg)),
			Hint:    tr(locale, "cli.rclone.extra_unparsable_hint", nil),
		}
	}
	return checkExtraArgs(parts, locale)
}

func extraValue(args []string, flag string) string {
	for i, arg := range args {
		if arg == flag && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(arg, flag+"=") {
			return strings.TrimPrefix(arg, flag+"=")
		}
	}
	return ""
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- preflight & mount

func (e *engine) preflight(name string, env []string, locale string) (string, error) {
	bin := rcloneBin()
	if bin == "" {
		return "", errTimeout
	}
	stdout, stderr, code, err := runCommand(60*time.Second, env, bin, "lsf", name+":", "--max-depth", "1")
	if err == errTimeout {
		return "", errTimeout
	}
	warned := strings.TrimSpace(stderr)
	lowered := strings.ToLower(warned)
	if strings.Contains(lowered, "not set in config") {
		return "", &rcloneError{
			Message: tr(locale, "cli.rclone.password_required", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.password_required_hint", varsOf("name", name)),
		}
	}
	if strings.Contains(lowered, "is it obscured") || strings.Contains(lowered, "failed to decrypt password") {
		return "", &rcloneError{
			Message: tr(locale, "cli.rclone.password_already_obscured", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.password_already_obscured_hint", nil),
		}
	}
	names := []string{}
	for _, l := range strings.Split(stdout, "\n") {
		if strings.TrimSpace(l) != "" {
			names = append(names, l)
		}
	}
	if code != 0 {
		combined := strings.TrimSpace(warned)
		if combined == "" {
			combined = strings.TrimSpace(stdout)
		}
		if len(combined) > 400 {
			combined = combined[len(combined)-400:]
		}
		hint := combined
		if hint == "" {
			hint = tr(locale, "cli.rclone.connect_failed_hint", varsOf("name", name))
		}
		return "", &rcloneError{
			Message: tr(locale, "cli.rclone.connect_failed", varsOf("name", name, "code", code)),
			Hint:    hint,
		}
	}
	if len(names) > 0 {
		skipped := 0
		for _, l := range strings.Split(warned, "\n") {
			if strings.Contains(strings.ToLower(l), "undecryptable") {
				skipped++
			}
		}
		note := ""
		if skipped > 0 {
			note = tr(locale, "cli.rclone.skipped_names", varsOf("count", skipped))
		}
		return tr(locale, "cli.rclone.readable_names", varsOf("name", name, "count", len(names), "note", note)), nil
	}
	undecryptable, realFailures := 0, []string{}
	for _, l := range strings.Split(warned, "\n") {
		ll := strings.ToLower(l)
		if strings.Contains(ll, "undecryptable") {
			undecryptable++
			if !strings.Contains(ll, "illegal base32") {
				realFailures = append(realFailures, l)
			}
		}
	}
	if len(realFailures) > 0 {
		parts := strings.Split(realFailures[0], "NOTICE:")
		detail := strings.TrimSpace(parts[len(parts)-1])
		if len(detail) > 90 {
			detail = detail[:90]
		}
		return "", &rcloneError{
			Message: tr(locale, "cli.rclone.wrong_password", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.wrong_password_hint", varsOf("detail", detail)),
		}
	}
	if undecryptable == 0 {
		return tr(locale, "cli.rclone.top_empty", varsOf("name", name)), nil
	}
	return tr(locale, "cli.rclone.top_foreign_only", varsOf("name", name, "count", undecryptable)), nil
}

func isDirEmpty(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(1)
	if len(names) == 0 {
		return true, nil
	}
	return false, err
}

func (e *engine) mount(name, mountpoint, password, pass2 string, readOnly, allowNonEmpty bool, extraArgs []string, locale string) (map[string]any, *rcloneError) {
	bin := rcloneBin()
	if bin == "" {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.not_installed", nil),
			Hint:    tr(locale, "cli.rclone.not_installed_hint", nil),
		}
	}
	remotes, rerr := readRemotes(locale)
	if rerr != nil {
		return nil, rerr
	}
	var remote *remoteRow
	for i := range remotes {
		if remotes[i].Name == name {
			remote = &remotes[i]
			break
		}
	}
	if remote == nil {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.no_such_remote", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.no_such_remote_mount_hint", nil),
		}
	}
	extras, rerr := checkExtraArgs(extraArgs, locale)
	if rerr != nil {
		return nil, rerr
	}
	cacheMode := extraValue(extras, "--vfs-cache-mode")
	if cacheMode == "" {
		cacheMode = vfsCacheMode
	}
	readOnly = readOnly || containsStr(extras, "--read-only")

	table := e.mountTable(true)
	e.stateMu.Lock()
	st := e.loadStateLocked()
	existing, hasExisting := st[name]
	e.stateMu.Unlock()
	if hasExisting && isMountedIn(recordPoint(existing), table) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.already_mounted", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.already_mounted_hint", varsOf("mountpoint", strOf(existing["mountpoint"]), "name", name)),
		}
	}

	targetText := strings.TrimSpace(mountpoint)
	if targetText == "" {
		targetText = defaultMountpoint(name)
	}
	target := expandHome(targetText)
	if !filepath.IsAbs(target) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.absolute_required", varsOf("path", target)),
			Hint:    tr(locale, "cli.rclone.absolute_required_hint", nil),
		}
	}
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.not_a_dir", varsOf("path", target)),
			Hint:    tr(locale, "cli.rclone.not_a_dir_hint", nil),
		}
	}
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		if empty, _ := isDirEmpty(target); !empty && !allowNonEmpty {
			return nil, &rcloneError{
				Message: tr(locale, "cli.rclone.not_empty", varsOf("path", target)),
				Hint:    tr(locale, "cli.rclone.not_empty_hint", nil),
			}
		}
	}
	if isMountedIn(resolveDir(target), table) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.point_taken", varsOf("path", target)),
			Hint:    tr(locale, "cli.rclone.point_taken_hint", varsOf("path", target)),
		}
	}
	key, rerr := passwordKey(name, locale)
	if rerr != nil {
		return nil, rerr
	}
	if remote.NeedsPassword && password == "" {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.password_required_mount", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.password_required_mount_hint", varsOf("name", name)),
		}
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.mkdir_failed", varsOf("path", target, "error", err.Error())),
			Hint:    tr(locale, "cli.rclone.mkdir_failed_hint", nil),
		}
	}
	resolvedTarget := resolveDir(target)
	for _, pid := range rcloneMountPids(name, resolvedTarget) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.process_exists", varsOf("pid", pid)),
			Hint:    tr(locale, "cli.rclone.process_exists_hint", varsOf("name", name)),
		}
	}

	args := []string{
		"mount", name + ":", target,
		"--vfs-cache-mode", vfsCacheMode,
		"--volname", name,
		"--daemon", "--daemon-wait", daemonWait,
	}
	if readOnly {
		args = append(args, "--read-only")
	}
	if allowNonEmpty {
		args = append(args, "--allow-non-empty")
	}
	args = append(args, extras...)

	env := augmentedEnv(filepath.Dir(bin))
	envKey := passwordEnvName(name, key)
	if password != "" {
		env = append(env, envKey+"="+Obscure(password))
	}
	envKey2 := passwordEnvName(name, "password2")
	if pass2 != "" && remote.Encrypted {
		env = append(env, envKey2+"="+Obscure(pass2))
	}

	var preflightNote string
	var err error
	preflightNote, err = e.preflight(name, env, locale)
	if err == errTimeout {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.mount_timeout", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.mount_timeout_hint", varsOf("name", name)),
		}
	}
	if err != nil {
		if re, ok := err.(*rcloneError); ok {
			return nil, re
		}
		return nil, &rcloneError{Message: err.Error()}
	}
	stdout, stderr, code, err := runCommand(90*time.Second, env, bin, args...)
	if err == errTimeout {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.mount_timeout", varsOf("name", name)),
			Hint:    tr(locale, "cli.rclone.mount_timeout_hint", varsOf("name", name)),
		}
	}
	if err != nil || code != 0 {
		out := strings.TrimSpace(stdout + stderr)
		if len(out) > 500 {
			out = out[len(out)-500:]
		}
		if out == "" {
			out = tr(locale, "cli.rclone.mount_failed_hint", nil)
		}
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.mount_failed", varsOf("code", code)),
			Hint:    out,
		}
	}

	point := resolveDir(target)
	startedAt := nowStr()
	e.forgetProbe(name)
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) && !isMountedIn(point, e.mountTable(true)) {
		time.Sleep(500 * time.Millisecond)
	}
	table = e.mountTable(true)
	if !isMountedIn(point, table) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.not_in_table", varsOf("point", point)),
			Hint:    tr(locale, "cli.rclone.not_in_table_hint", varsOf("name", name)),
		}
	}

	warmStart := time.Now()
	readable := false
	warmErr := ""
	for time.Since(warmStart).Seconds() < 60 {
		firstRead, over := e.readDirBounded(point, 6, 6, locale)
		if over {
			warmErr = tr(locale, "cli.rclone.read_budget_exceeded", varsOf("point", point, "seconds", 6))
			break
		}
		if firstRead != nil && boolOf(firstRead["ok"]) {
			readable = true
			break
		}
		if firstRead != nil {
			warmErr = strOf(firstRead["error"])
		}
		time.Sleep(1 * time.Second)
	}
	warmupMs := time.Since(warmStart).Milliseconds()

	pids := rcloneMountPids(name, point)
	var pidAny any
	if len(pids) > 0 {
		pidAny = pids[len(pids)-1]
	}
	if !readable {
		_, _ = e.detach(point, firstIntOrZero(pids), locale)
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.mounted_unreadable", varsOf("name", name, "seconds", 60)),
			Hint:    firstNonEmptyStr(warmErr, tr(locale, "cli.rclone.mounted_unreadable_hint", varsOf("name", name))),
		}
	}

	record := map[string]any{
		"name":                name,
		"remote":              name + ":",
		"type":                remote.Type,
		"encrypted":           remote.Encrypted,
		"mountpoint":          target,
		"mountpoint_resolved": point,
		"source":              table[point].Source,
		"pid":                 pidAny,
		"read_only":           readOnly,
		"cache":               cacheMode,
		"extra_args":          extras,
		"started_at":          startedAt,
		"readable":            readable,
		"readable_at":         nowStr(),
		"warmup_ms":           warmupMs,
		"warmup_error":        warmErr,
		"probed_at":           nil,
		"probe":               nil,
		"probe_fails":         0,
		"preflight":           preflightNote,
	}
	e.stateMu.Lock()
	st = e.loadStateLocked()
	st[name] = record
	e.saveStateLocked()
	e.stateMu.Unlock()

	e.ensureStarted(locale)
	return record, nil
}

func firstIntOrZero(pids []int) int {
	if len(pids) == 0 {
		return 0
	}
	return pids[len(pids)-1]
}

// ---------------------------------------------------------------- detach & umount

func (e *engine) detach(point string, pid int, locale string) ([]string, *rcloneError) {
	steps := []string{}
	umountBin := findSysBin("umount", "/sbin/umount")
	if isMountedIn(point, e.mountTable(true)) {
		var code int
		if e.testUmountFn != nil {
			code, _ = e.testUmountFn(point)
		} else {
			_, _, code, _ = runCommand(30*time.Second, cleanEnv(), umountBin, point)
		}
		steps = append(steps, "umount "+point+" → "+anyStr(code))
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && isMountedIn(point, e.mountTable(true)) {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if isMountedIn(point, e.mountTable(true)) && pidAlive(pid) {
		if err := syscall.Kill(pid, syscall.SIGTERM); err == nil {
			steps = append(steps, "SIGTERM "+anyStr(pid))
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && isMountedIn(point, e.mountTable(true)) {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if isMountedIn(point, e.mountTable(true)) {
		if du := findSysBin("diskutil", "/usr/sbin/diskutil"); executableFile(du) {
			_, _, code, _ := runCommand(30*time.Second, cleanEnv(), du, "unmount", "force", point)
			steps = append(steps, "diskutil unmount force → "+anyStr(code))
			time.Sleep(1 * time.Second)
		}
	}
	if isMountedIn(point, e.mountTable(true)) {
		return nil, &rcloneError{
			Message: tr(locale, "cli.rclone.cannot_umount", varsOf("point", point)),
			Hint:    tr(locale, "cli.rclone.cannot_umount_hint", varsOf("point", point)),
		}
	}
	return steps, nil
}

func (e *engine) umount(name, locale string) (map[string]any, *rcloneError) {
	rec, rerr := e.recordFor(name, locale)
	if rerr != nil {
		return nil, rerr
	}
	point := recordPoint(rec)
	pid, _ := anyInt(rec["pid"])
	steps, rerr := e.detach(point, pid, locale)
	if rerr != nil {
		return nil, rerr
	}
	e.stateMu.Lock()
	st := e.loadStateLocked()
	delete(st, name)
	e.saveStateLocked()
	e.stateMu.Unlock()
	e.forgetProbe(name)
	return map[string]any{
		"name": name, "mountpoint": point, "steps": steps, "mounted": false,
	}, nil
}

// ---------------------------------------------------------------- status & cell

func (e *engine) liveRow(rec map[string]any, table map[string]mountMeta) map[string]any {
	row := copyMap(rec)
	point := recordPoint(rec)
	meta, mounted := table[point]
	pid, _ := anyInt(rec["pid"])
	alive := pidAlive(pid)
	probe, _ := rec["probe"].(map[string]any)
	hasProbe := probe != nil && len(probe) > 0
	warming := ageSeconds(rec) < warmupSeconds
	runtime := e.probeRuntime(strOf(rec["name"]))
	fails, _ := anyInt(rec["probe_fails"])

	var probeVal any
	if hasProbe {
		probeVal = probe
	} else {
		probeVal = nil
	}
	var stuckSecs any
	if runtime != nil && boolOf(runtime["stuck"]) {
		stuckSecs = runtime["seconds"]
	}
	var probeErr string
	if hasProbe {
		probeErr = strOf(probe["error"])
	}
	var sourceNow any
	if mounted {
		sourceNow = meta.Source
	}
	var probeOK any
	if hasProbe {
		probeOK = boolOf(probe["ok"])
	}

	row["mounted"] = mounted
	row["probe_running"] = runtime != nil
	row["probe_stuck_seconds"] = stuckSecs
	row["probe_error"] = probeErr
	row["probe"] = probeVal
	row["pid_alive"] = alive
	row["source_now"] = sourceNow
	row["probe_ok"] = probeOK
	row["probe_fails"] = fails
	row["warming"] = warming
	row["dropped"] = !mounted
	row["stale"] = mounted && !alive
	row["degraded"] = mounted && !warming && fails >= 3
	return row
}

func (e *engine) snapshotRecords() []map[string]any {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.loadStateLocked()
	keys := make([]string, 0, len(st))
	for k := range st {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, copyMap(st[k]))
	}
	return out
}

func (e *engine) mountsList(autoProbe bool, locale string) []map[string]any {
	table := e.mountTable(true)
	records := e.snapshotRecords()
	sort.SliceStable(records, func(i, j int) bool {
		si, sj := strOf(records[i]["started_at"]), strOf(records[j]["started_at"])
		if si != sj {
			return si < sj
		}
		return strOf(records[i]["name"]) < strOf(records[j]["name"])
	})
	rows := make([]map[string]any, 0, len(records))
	for _, r := range records {
		rows = append(rows, e.liveRow(r, table))
	}
	if autoProbe {
		for i, row := range rows {
			if !boolOf(row["mounted"]) || boolOf(row["warming"]) {
				continue
			}
			if secondsSince(strOf(row["probed_at"])) < probeEverySeconds {
				continue
			}
			name := strOf(row["name"])
			e.startProbe(name, locale)
			if rec, rerr := e.recordFor(name, locale); rerr == nil {
				rows[i] = e.liveRow(rec, table)
			}
		}
	}
	return rows
}

func extraArgsList(v any) []string {
	out := []string{}
	switch l := v.(type) {
	case []string:
		return append(out, l...)
	case []any:
		for _, item := range l {
			out = append(out, anyStr(item))
		}
	}
	return out
}

func (e *engine) untracked(table map[string]mountMeta) []map[string]string {
	known := map[string]bool{}
	for _, r := range e.snapshotRecords() {
		known[normPoint(recordPoint(r))] = true
	}
	keys := make([]string, 0, len(table))
	for p := range table {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	out := []map[string]string{}
	for _, p := range keys {
		if known[p] {
			continue
		}
		src := strings.ToLower(table[p].Source)
		if strings.Contains(src, "rclone") || strings.Contains(src, "fuse") {
			out = append(out, map[string]string{"mountpoint": p, "source": table[p].Source})
		}
	}
	return out
}

func (e *engine) status(autoProbe bool, locale string) map[string]any {
	bin := rcloneBin()
	table := e.mountTable(true)
	rows := e.mountsList(autoProbe, locale)
	liveByName := map[string]map[string]any{}
	for _, r := range rows {
		liveByName[strOf(r["name"])] = r
	}
	remotes := []map[string]any{}
	rRows, _ := readRemotes(locale)
	for _, r := range rRows {
		rec := liveByName[r.Name]
		tracked := rec != nil
		row := map[string]any{
			"name":            r.Name,
			"type":            r.Type,
			"encrypted":       r.Encrypted,
			"needs_password":  r.NeedsPassword,
			"needs_password2": r.NeedsPassword2,
			"target":          r.Target,
			"stored_secret":   r.StoredSecret,
			"tracked":         tracked,
			"mounted":         false,
			"readable":        false,
			"warming":         false,
			"warmup_ms":       nil,
			"mountpoint":      defaultMountpoint(r.Name),
			"pid":             nil,
			"pid_alive":       false,
			"uptime":          nil,
			"cache":           nil,
			"extra_args":      []string{},
			"read_only":       false,
		}
		if rec != nil {
			row["mounted"] = boolOf(rec["mounted"])
			row["readable"] = boolOf(rec["readable"])
			row["warming"] = boolOf(rec["warming"])
			row["warmup_ms"] = rec["warmup_ms"]
			row["mountpoint"] = rec["mountpoint"]
			if p, ok := anyInt(rec["pid"]); ok {
				row["pid"] = p
			}
			row["pid_alive"] = boolOf(rec["pid_alive"])
			row["uptime"] = rec["started_at"]
			row["cache"] = rec["cache"]
			row["extra_args"] = extraArgsList(rec["extra_args"])
			row["read_only"] = boolOf(rec["read_only"])
		}
		remotes = append(remotes, row)
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	mountTableOut := map[string]string{}
	for point, meta := range table {
		if strings.Contains(meta.Opts, "fuse") || strings.Contains(meta.Source, "rclone") {
			mountTableOut[point] = meta.Source
		}
	}
	var binPath any
	if bin != "" {
		binPath = bin
	}
	version := ""
	if bin != "" {
		version = rcloneVersion()
	}
	cf := configPath()
	_, cfErr := os.Stat(cf)
	return map[string]any{
		"rclone": map[string]any{
			"installed":     bin != "",
			"path":          binPath,
			"version":       version,
			"config":        cf,
			"config_exists": cfErr == nil,
		},
		"mount_root":     defaultMountpoint(""),
		"state_path":     statePath(),
		"vfs_cache_mode": vfsCacheMode,
		"remotes":        remotes,
		"mounts":         rows,
		"untracked":      e.untracked(table),
		"watcher": map[string]any{
			"started":      e.isWatching(),
			"tick_seconds": tickSeconds,
			"probe_every":  probeEverySeconds,
		},
		"checked_at":  nowStr(),
		"mount_table": mountTableOut,
	}
}

func sepFor(locale string) string {
	return tr(locale, "cli.rclone.name_sep", nil)
}

func (e *engine) cell(locale string) (string, string, string) {
	if rcloneBin() == "" {
		return "warn", tr(locale, "cli.rclone.cell_not_installed", nil), "brew install rclone"
	}
	cf := configPath()
	if _, err := os.Stat(cf); err != nil {
		return "warn", tr(locale, "cli.rclone.cell_no_config", nil),
			tr(locale, "cli.rclone.cell_no_config_detail", varsOf("path", cf))
	}
	rows := e.mountsList(false, locale)
	if len(rows) == 0 {
		remotes, _ := readRemotes(locale)
		return "ok", tr(locale, "cli.rclone.cell_idle", nil),
			tr(locale, "cli.rclone.cell_idle_detail", varsOf("count", len(remotes)))
	}
	sep := sepFor(locale)
	dropped, degraded, stuck, unreadable := []string{}, []string{}, []string{}, []string{}
	aliveRows := []map[string]any{}
	for _, r := range rows {
		if boolOf(r["dropped"]) {
			dropped = append(dropped, strOf(r["name"]))
		}
		if boolOf(r["degraded"]) {
			degraded = append(degraded, strOf(r["name"]))
		}
		if ss, ok := r["probe_stuck_seconds"]; ok && ss != nil {
			stuck = append(stuck, tr(locale, "cli.rclone.stuck_item", varsOf("name", strOf(r["name"]), "seconds", ss)))
		}
		if strOf(r["probe_error"]) != "" && !boolOf(r["warming"]) && boolOf(r["mounted"]) {
			unreadable = append(unreadable, strOf(r["name"]))
		}
		if boolOf(r["mounted"]) {
			aliveRows = append(aliveRows, r)
		}
	}
	if len(unreadable) > 0 && len(stuck) == 0 {
		detail := ""
		for _, r := range rows {
			if strOf(r["name"]) == unreadable[0] {
				detail = strOf(r["probe_error"])
				break
			}
		}
		return "warn",
			tr(locale, "cli.rclone.cell_unreadable_summary", varsOf("names", strings.Join(unreadable, sep))),
			tr(locale, "cli.rclone.cell_unreadable_detail", varsOf("detail", detail))
	}
	if len(stuck) > 0 {
		return "alert",
			tr(locale, "cli.rclone.cell_unreadable_summary", varsOf("names", strings.Join(stuck, sep))),
			tr(locale, "cli.rclone.cell_stuck_detail", nil)
	}
	if len(dropped) > 0 {
		return "alert",
			tr(locale, "cli.rclone.cell_dropped_summary", varsOf("count", len(dropped), "names", strings.Join(dropped, sep))),
			tr(locale, "cli.rclone.cell_dropped_detail", nil)
	}
	if len(degraded) > 0 {
		return "warn",
			tr(locale, "cli.rclone.cell_degraded_summary", varsOf("names", strings.Join(degraded, sep))),
			tr(locale, "cli.rclone.cell_degraded_detail", nil)
	}
	names := []string{}
	pairs := []string{}
	for _, r := range aliveRows {
		names = append(names, strOf(r["name"]))
		pairs = append(pairs, strOf(r["name"])+" → "+strOf(r["mountpoint"]))
	}
	return "ok",
		tr(locale, "cli.rclone.cell_mounted_summary", varsOf("count", len(aliveRows), "names", strings.Join(names, sep))),
		strings.Join(pairs, sep)
}

// ---------------------------------------------------------------- watcher loop

func (e *engine) isWatching() bool {
	e.watchMu.Lock()
	defer e.watchMu.Unlock()
	return e.watchRunning
}

func (e *engine) ensureStarted(locale string) {
	e.watchMu.Lock()
	defer e.watchMu.Unlock()
	if e.watchRunning {
		return
	}
	e.watchRunning = true
	go func() {
		for {
			func() {
				defer func() { _ = recover() }()
				loc := kit.ConfiguredLocale()
				_ = e.mountTable(true)
				_ = e.mountsList(true, loc)
			}()
			time.Sleep(tickSeconds * time.Second)
		}
	}()
}
