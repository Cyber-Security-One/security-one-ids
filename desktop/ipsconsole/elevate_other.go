//go:build !darwin && !windows

package main

import (
	"context"
	"errors"
	"os/exec"
)

// Linux drops inline through Suricata; the console is for macOS and Windows.
func runElevated(ctx context.Context, a *Agent, args []string) ([]byte, error) {
	return nil, errors.New("此平台不支援從主控台變更防火牆")
}

func hideWindow(cmd *exec.Cmd) {}
