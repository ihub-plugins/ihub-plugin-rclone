package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	kit "ihub-plugin-rclone/kit"
)

//go:embed locales/zh-CN.json
var zhCNRaw []byte

//go:embed locales/en.json
var enRaw []byte

//go:embed panel/index.html
var PanelIndexHTML []byte

var catalogZH = map[string]string{}
var catalogEN = map[string]string{}

func init() {
	_ = json.Unmarshal(zhCNRaw, &catalogZH)
	_ = json.Unmarshal(enRaw, &catalogEN)
}

func tr(locale, key string, vars map[string]any) string {
	var s string
	if kit.IsZh(locale) {
		s = catalogZH[key]
	}
	if s == "" {
		s = catalogEN[key]
	}
	if s == "" {
		s = key
	}
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{"+k+"}", anyStr(v))
	}
	return s
}

func anyStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return fmt.Sprintf("%d", x)
	case int64:
		return fmt.Sprintf("%d", x)
	case float64:
		return fmt.Sprintf("%g", x)
	default:
		return fmt.Sprint(x)
	}
}
