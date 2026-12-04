//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"fyne.io/systray"
)

const trayAvailable = true

func runTray(s *server, url string) {
	systray.Run(func() {
		systray.SetIcon(shieldICO(0x6e, 0x76, 0x81))
		systray.SetTitle("Security One IPS")
		systray.SetTooltip("Security One IPS")

		open := systray.AddMenuItem("開啟 IPS 主控台", "")
		systray.AddSeparator()
		state := systray.AddMenuItem("讀取中…", "")
		state.Disable()
		systray.AddSeparator()
		quit := systray.AddMenuItem("結束主控台", "IPS 防護本身由背景服務執行，不受影響")

		go func() {
			for {
				select {
				case <-open.ClickedCh:
					openBrowser(url)
				case <-quit.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()

		go func() {
			for {
				refreshTray(s, state)
				time.Sleep(time.Minute)
			}
		}()
	}, func() {})
}

func refreshTray(s *server, item *systray.MenuItem) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	raw, err := s.agent.Status(ctx)
	if err != nil {
		item.SetTitle("無法讀取 agent 狀態")
		systray.SetIcon(shieldICO(0xd9, 0x9a, 0x06))
		return
	}
	var st struct {
		State  string `json:"state"`
		Policy struct {
			Stage string `json:"stage"`
		} `json:"policy"`
		Counts struct {
			Blocks int `json:"blocks"`
		} `json:"counts"`
		Recent []struct {
			Action string `json:"action"`
		} `json:"recent"`
	}
	_ = json.Unmarshal(raw, &st)

	would := 0
	for _, r := range st.Recent {
		if r.Action == "would_block" {
			would++
		}
	}
	stage := map[string]string{"observe": "觀察模式", "alert": "告警模式", "enforce": "封鎖模式"}[st.Policy.Stage]
	if stage == "" {
		stage = st.Policy.Stage
	}
	item.SetTitle(fmt.Sprintf("%s · 封鎖 %d · 近期會封鎖 %d", stage, st.Counts.Blocks, would))
	systray.SetTooltip("Security One IPS — " + stage)

	switch st.State {
	case "ok":
		systray.SetIcon(shieldICO(0x16, 0xa3, 0x4a))
	case "degraded", "unknown":
		systray.SetIcon(shieldICO(0xd9, 0x9a, 0x06))
	case "observing":
		systray.SetIcon(shieldICO(0x0e, 0x8f, 0xb0))
	default:
		systray.SetIcon(shieldICO(0x6e, 0x76, 0x81))
	}
}

func showError(msg string) {
	user32 := syscall.NewLazyDLL("user32.dll")
	box := user32.NewProc("MessageBoxW")
	t, _ := syscall.UTF16PtrFromString(msg)
	c, _ := syscall.UTF16PtrFromString("Security One IPS")
	box.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), 0x10)
}
