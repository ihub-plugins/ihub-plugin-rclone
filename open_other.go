//go:build !darwin

package main

import "os/exec"

func openSystemPath(path string, _ bool) error {
	return exec.Command("xdg-open", path).Run()
}
