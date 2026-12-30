//go:build darwin

package main

import (
	"os/exec"
)

func openSystemPath(path string, text bool) error {
	args := []string{}
	if text {
		args = append(args, "-t")
	}
	args = append(args, path)
	return exec.Command("open", args...).Run()
}
