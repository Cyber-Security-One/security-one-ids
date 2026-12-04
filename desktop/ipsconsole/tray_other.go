//go:build !windows

package main

import (
	"fmt"
	"os"
)

const trayAvailable = false

func runTray(s *server, url string) {}

func showError(msg string) { fmt.Fprintln(os.Stderr, "Security One IPS:", msg) }
