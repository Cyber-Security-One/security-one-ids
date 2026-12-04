//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// runElevated runs the agent command through a UAC prompt. An elevated
// process cannot hand its stdout back to a non-elevated parent, so it writes
// its answer to a file in this user's temp directory, which is read after it
// exits.
//
// The command is a PowerShell script passed with -EncodedCommand, so there is
// no command-line quoting to get wrong: every argument is a single-quoted
// PowerShell literal, and the only character that ends one ('), is doubled.
func runElevated(ctx context.Context, a *Agent, args []string) ([]byte, error) {
	outFile := filepath.Join(os.TempDir(), fmt.Sprintf("securityone-ips-%d-%d.json", os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(outFile)

	quoted := make([]string, 0, len(args))
	for _, arg := range args {
		quoted = append(quoted, psQuote(arg))
	}
	script := fmt.Sprintf("Set-Location -LiteralPath %s; & %s %s 2>&1 | Out-File -LiteralPath %s -Encoding utf8",
		psQuote(a.Dir), psQuote(a.PHP), strings.Join(quoted, " "), psQuote(outFile))

	params := "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand " + encodePS(script)

	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString("powershell.exe")
	p, _ := windows.UTF16PtrFromString(params)
	dir, _ := windows.UTF16PtrFromString(a.Dir)

	info := &shellExecuteInfo{
		mask:       seeMaskNoCloseProcess | seeMaskNoAsync,
		verb:       verb,
		file:       file,
		parameters: p,
		directory:  dir,
		show:       windows.SW_HIDE,
	}
	info.size = uint32(unsafe.Sizeof(*info))

	if ok, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(info))); ok == 0 {
		if callErr == windows.ERROR_CANCELLED {
			return nil, fmt.Errorf("已取消授權")
		}
		return nil, fmt.Errorf("無法提升權限：%v", callErr)
	}
	if info.process == 0 {
		return nil, fmt.Errorf("無法提升權限：沒有取得程序")
	}
	defer windows.CloseHandle(info.process)

	deadline := 3 * time.Minute
	if dl, ok := ctx.Deadline(); ok {
		deadline = time.Until(dl)
	}
	ev, err := windows.WaitForSingleObject(info.process, uint32(deadline.Milliseconds()))
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		return nil, fmt.Errorf("等待逾時")
	}

	return os.ReadFile(outFile)
}

// SHELLEXECUTEINFOW. golang.org/x/sys/windows does not carry it; Go's struct
// layout matches the C one on both 32- and 64-bit Windows, padding included.
type shellExecuteInfo struct {
	size        uint32
	mask        uint32
	hwnd        uintptr
	verb        *uint16
	file        *uint16
	parameters  *uint16
	directory   *uint16
	show        int32
	instApp     uintptr
	idList      uintptr
	class       *uint16
	keyClass    uintptr
	hotKey      uint32
	iconMonitor uintptr
	process     windows.Handle
}

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
)

var procShellExecuteExW = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
