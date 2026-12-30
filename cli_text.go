package main

import (
	"fmt"
	"strings"
)

// cli_text.go provides human-readable CLI summaries alongside the HTTP JSON contract.
// The structured JSON fields are unchanged; `text` is picked up by the ihub CLI/launcher runner.

func rcloneHumanBytes(v any) string {
	n, ok := anyInt(v)
	if !ok {
		return "-"
	}
	f := float64(n)
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	idx := 0
	for f >= 1024 && idx < len(units)-1 {
		f /= 1024
		idx++
	}
	return fmt.Sprintf("%.1f %s", f, units[idx])
}

func statusCLIText(st map[string]any, locale string) string {
	var b strings.Builder
	rinfo, _ := st["rclone"].(map[string]any)
	version := strOf(rinfo["version"])
	if version == "" {
		version = tr(locale, "cli.rclone.not_installed_short", nil)
	}
	cf := strOf(rinfo["config"])
	b.WriteString(tr(locale, "cli.text.headline", varsOf("version", version, "path", cf)) + "\n")

	remotes, _ := st["remotes"].([]map[string]any)
	if remotes == nil {
		// JSON round-trip / generic maps
		if rawList, ok := st["remotes"].([]any); ok {
			remotes = make([]map[string]any, 0, len(rawList))
			for _, item := range rawList {
				if m, ok := item.(map[string]any); ok {
					remotes = append(remotes, m)
				}
			}
		}
	}
	mountedCount := 0
	mountedNames := []string{}
	for _, r := range remotes {
		if boolOf(r["mounted"]) {
			mountedCount++
			mountedNames = append(mountedNames, strOf(r["name"]))
		}
	}
	b.WriteString(tr(locale, "cli.text.summary", varsOf("mounted", mountedCount, "total", len(remotes))) + "\n")

	if len(remotes) == 0 {
		b.WriteString("\n" + tr(locale, "cli.text.remotes_empty", nil))
		return b.String()
	}

	b.WriteString("\n" + tr(locale, "cli.text.section_remotes", nil) + "\n")
	for _, r := range remotes {
		name := strOf(r["name"])
		typ := strOf(r["type"])
		state := tr(locale, "cli.text.state_unmounted", nil)
		if boolOf(r["dropped"]) {
			state = tr(locale, "cli.rclone.state_dropped", nil)
		} else if boolOf(r["mounted"]) {
			state = tr(locale, "cli.text.state_mounted", nil)
			if strOf(r["probe_error"]) != "" {
				state += "(" + tr(locale, "cli.text.read_issue", nil) + ")"
			}
		}
		tags := []string{state}
		if boolOf(r["encrypted"]) {
			tags = append(tags, tr(locale, "cli.rclone.tag_encrypted", nil))
		}
		if typ != "" && typ != "crypt" {
			tags = append(tags, typ)
		}
		if boolOf(r["read_only"]) {
			tags = append(tags, tr(locale, "cli.text.tag_readonly", nil))
		}
		if !boolOf(r["mounted"]) && boolOf(r["needs_password"]) && !boolOf(r["stored_secret"]) {
			tags = append(tags, tr(locale, "cli.rclone.tag_needs_password", nil))
		}
		line := "  - " + name + "  " + strings.Join(tags, " · ")
		if boolOf(r["mounted"]) {
			line += "  → " + strOf(r["mountpoint"])
		} else if target := strOf(r["target"]); target != "" {
			line += "  (" + tr(locale, "cli.text.target_label", nil) + " " + target + ")"
		}
		b.WriteString(line + "\n")
	}
	if len(mountedNames) > 0 {
		b.WriteString("\n" + tr(locale, "cli.rclone.umount_command", varsOf("name", mountedNames[0])) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func mountCLIText(rec map[string]any, locale string) string {
	name := strOf(rec["name"])
	pid := 0
	if p, ok := anyInt(rec["pid"]); ok {
		pid = p
	}
	line := tr(locale, "cli.rclone.mounted_ok", varsOf(
		"name", name, "mountpoint", strOf(rec["mountpoint"]), "pid", pid, "cache", strOf(rec["cache"]),
	))
	lines := []string{line}
	if pre := strOf(rec["preflight"]); pre != "" {
		lines = append(lines, "  "+pre)
	}
	lines = append(lines, tr(locale, "cli.rclone.umount_command", varsOf("name", name)))
	return strings.Join(lines, "\n")
}

func umountCLIText(res map[string]any, locale string) string {
	return tr(locale, "cli.rclone.umounted_ok", varsOf("name", strOf(res["name"]), "mountpoint", strOf(res["mountpoint"])))
}

func probeCLIText(p map[string]any, name string, locale string) string {
	if boolOf(p["running"]) {
		note := strOf(p["note"])
		if note == "" {
			note = tr(locale, "cli.rclone.probe_running", varsOf("seconds", p["stuck_seconds"]))
		}
		return tr(locale, "cli.rclone.probe_running_line", varsOf("note", note))
	}
	if !boolOf(p["ok"]) {
		errMsg := strOf(p["error"])
		if errMsg == "" {
			errMsg = tr(locale, "cli.rclone.read_no_result", nil)
		}
		out := tr(locale, "cli.rclone.probe_failed", varsOf("error", errMsg))
		if hint := strOf(p["hint"]); hint != "" {
			out += "\n  " + hint
		}
		return out
	}
	dirs, _ := anyInt(p["dirs"])
	files, _ := anyInt(p["files"])
	ms, _ := anyInt(p["took_ms"])
	out := tr(locale, "cli.rclone.probe_ok", varsOf(
		"name", name, "dirs", dirs, "files", files,
		"total", rcloneHumanBytes(p["total"]), "free", rcloneHumanBytes(p["free"]), "ms", ms,
	))
	names := []string{}
	switch raw := p["names"].(type) {
	case []string:
		names = append(names, raw...)
	case []any:
		for _, item := range raw {
			if s := strOf(item); s != "" {
				names = append(names, s)
			}
		}
	}
	if len(names) > 0 {
		out += "\n" + tr(locale, "cli.rclone.probe_names", varsOf("names", strings.Join(names, "、")))
	}
	return out
}
