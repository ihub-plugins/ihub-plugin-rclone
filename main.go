package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	kit "ihub-plugin-rclone/kit"
)

func writeRcloneError(w http.ResponseWriter, rerr *rcloneError) {
	kit.WriteJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rerr.Message, "hint": rerr.Hint})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(dst); err != nil && err != io.EOF {
		kit.WriteJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return false
	}
	return true
}

func mergeOK(base map[string]any) map[string]any {
	out := make(map[string]any, len(base)+1)
	for k, v := range base {
		out[k] = v
	}
	out["ok"] = true
	return out
}

// NewHandler exposes the rclone plugin over the standard HTTP plugin contract.
func NewHandler() http.Handler {
	eng := engineSingleton
	mux := http.NewServeMux()

	mux.HandleFunc("GET /tile/cells", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		st, summary, detail := eng.cell(locale)
		cell := kit.Cell{
			ID:         "rclone.mounts",
			Title:      tr(locale, "tile.mounts.title", nil),
			Status:     st,
			Summary:    summary,
			UpdatedAt:  time.Now().Unix(),
			Href:       "/?tool=rclone",
			Zone:       "status",
			Order:      52,
			StaleAfter: 1800,
			Source:     "rclone:watch",
		}
		if detail != "" {
			cell.Detail = []kit.DetailItem{{Text: detail}}
		}
		kit.WriteJSON(w, http.StatusOK, map[string]any{"cells": []kit.Cell{cell}})
	})

	// Panel language lookup (panel calls /api/settings on its own plugin origin).
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		loc := kit.ConfiguredLocale()
		kit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": map[string]any{"ui_language": loc}})
	})

	mux.HandleFunc("GET /api/rclone", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		eng.ensureStarted(locale)
		st := eng.status(false, locale)
		st["text"] = statusCLIText(st, locale)
		kit.WriteJSON(w, http.StatusOK, mergeOK(st))
	})

	mux.HandleFunc("POST /api/rclone/mount", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		var body struct {
			Name          string `json:"name"`
			Mountpoint    string `json:"mountpoint"`
			Password      string `json:"password"`
			Password2     string `json:"password2"`
			ReadOnly      bool   `json:"read_only"`
			AllowNonEmpty bool   `json:"allow_non_empty"`
			Extra         string `json:"extra"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		extraArgs, rerr := splitExtraArgs(body.Extra, locale)
		if rerr != nil {
			writeRcloneError(w, rerr)
			return
		}
		rec, rerr := eng.mount(strings.TrimSpace(body.Name), strings.TrimSpace(body.Mountpoint), body.Password, body.Password2, body.ReadOnly, body.AllowNonEmpty, extraArgs, locale)
		if rerr != nil {
			writeRcloneError(w, rerr)
			return
		}
		kit.WriteJSON(w, http.StatusOK, map[string]any{
			"ok": true, "mounted": rec, "status": eng.status(false, locale), "text": mountCLIText(rec, locale),
		})
	})

	mux.HandleFunc("POST /api/rclone/umount", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		var body struct {
			Name string `json:"name"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		res, rerr := eng.umount(strings.TrimSpace(body.Name), locale)
		if rerr != nil {
			writeRcloneError(w, rerr)
			return
		}
		out := mergeOK(res)
		out["status"] = eng.status(false, locale)
		out["text"] = umountCLIText(res, locale)
		kit.WriteJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /api/rclone/probe", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		var body struct {
			Name string `json:"name"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		p, rerr := eng.probe(strings.TrimSpace(body.Name), locale)
		if rerr != nil {
			writeRcloneError(w, rerr)
			return
		}
		kit.WriteJSON(w, http.StatusOK, map[string]any{
			"ok": true, "probe": p, "status": eng.status(false, locale), "text": probeCLIText(p, strings.TrimSpace(body.Name), locale),
		})
	})

	mux.HandleFunc("POST /api/rclone/open-config", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		p := configPath()
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			writeRcloneError(w, &rcloneError{
				Message: tr(locale, "cli.rclone.open_config_missing", map[string]any{"path": p}),
				Hint:    tr(locale, "cli.rclone.open_config_missing_hint", nil),
			})
			return
		}
		if err := openSystemPath(p, true); err != nil {
			writeRcloneError(w, &rcloneError{
				Message: tr(locale, "cli.rclone.open_config_failed", map[string]any{"error": err.Error()}),
				Hint:    tr(locale, "cli.rclone.open_config_failed_hint", map[string]any{"path": p}),
			})
			return
		}
		kit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
	})

	mux.HandleFunc("POST /api/rclone/open-mountpoint", func(w http.ResponseWriter, r *http.Request) {
		locale := kit.Locale(r)
		var body struct {
			Name string `json:"name"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		name := strings.TrimSpace(body.Name)
		rec, rerr := eng.recordFor(name, locale)
		if rerr != nil {
			writeRcloneError(w, rerr)
			return
		}
		point := recordPoint(rec)
		if !isMountedIn(point, eng.mountTable(true)) {
			writeRcloneError(w, &rcloneError{
				Message: tr(locale, "cli.rclone.mount_not_open", map[string]any{"name": name}),
				Hint:    tr(locale, "cli.rclone.mount_not_open_hint", map[string]any{"name": name}),
			})
			return
		}
		if fi, err := os.Stat(point); err != nil || !fi.IsDir() {
			writeRcloneError(w, &rcloneError{
				Message: tr(locale, "cli.rclone.mount_point_missing", map[string]any{"path": point}),
				Hint:    tr(locale, "cli.rclone.mount_not_open_hint", map[string]any{"name": name}),
			})
			return
		}
		if err := openSystemPath(point, false); err != nil {
			writeRcloneError(w, &rcloneError{
				Message: tr(locale, "cli.rclone.open_mount_failed", map[string]any{"error": err.Error()}),
				Hint:    tr(locale, "cli.rclone.open_mount_failed_hint", map[string]any{"path": point}),
			})
			return
		}
		kit.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "mountpoint": point})
	})

	return mux
}

// Main serves the plugin as a standalone process on IHUB_LISTEN.
func main() {
	if err := kit.Run("rclone", NewHandler()); err != nil {
		log.Fatal(err)
	}
}
