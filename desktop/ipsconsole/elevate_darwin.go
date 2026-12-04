//go:build darwin

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// runElevated asks for an administrator password through the standard macOS
// dialog, then runs the agent command as root. AppleScript's `do shell script
// ... with administrator privileges` is the supported way for a GUI app to do
// this without installing a privileged helper.
func runElevated(ctx context.Context, a *Agent, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	parts := []string{"cd", shellQuote(a.Dir), "&&", shellQuote(a.PHP)}
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	shell := strings.Join(parts, " ")

	script := fmt.Sprintf(`do shell script "%s" with prompt "Security One IPS 需要管理員權限來變更防火牆。" with administrator privileges`,
		appleScriptEscape(shell))

	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).CombinedOutput()
	if err != nil && strings.Contains(string(out), "-128") {
		return out, fmt.Errorf("已取消授權")
	}
	return out, err
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func appleScriptEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
