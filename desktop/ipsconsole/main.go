// Security One IPS console.
//
// A small local web console for the host IPS, served on 127.0.0.1 only. On
// Windows it lives in the notification area; on macOS the menu bar app opens
// it. It reads the agent's state without privileges and asks the OS for an
// administrator prompt for every change, so it never runs privileged itself
// and never holds a credential.
//
// Three things keep a localhost console from being a remote control for any
// web page the user visits:
//   - the listener is bound to 127.0.0.1;
//   - the Host header must be exactly that listener (DNS rebinding);
//   - the session cookie is SameSite=Strict, and writes must be JSON, which a
//     cross-site form cannot send without a preflight this server never grants.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed ui/index.html
var uiFS embed.FS

var version = "dev"

const preferredPort = 47815

type server struct {
	agent    *Agent
	token    string
	host     string
	mu       sync.Mutex // one privileged action at a time
	lastSeen atomic.Int64
}

func main() {
	agentDir := flag.String("agent", "", "agent install directory")
	noTray := flag.Bool("no-tray", false, "do not show a tray icon (serve, open the browser, exit when idle)")
	noOpen := flag.Bool("no-open", false, "do not open the browser on start")
	flag.Parse()

	// A second launch (the user clicking the shortcut again) opens the
	// running console instead of starting another one.
	if url, ok := runningConsole(); ok {
		openBrowser(url)
		return
	}

	agent, err := NewAgent(*agentDir)
	if err != nil {
		fatal(err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", preferredPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fatal(err)
		}
	}

	s := &server{agent: agent, token: randomToken(), host: ln.Addr().String()}
	s.lastSeen.Store(time.Now().Unix())
	url := fmt.Sprintf("http://%s/?t=%s", s.host, s.token)
	rememberConsole(url)
	defer forgetConsole()

	go func() {
		if err := http.Serve(ln, s.routes()); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Println(err)
		}
	}()

	if !*noOpen {
		openBrowser(url)
	}

	if trayAvailable && !*noTray {
		runTray(s, url) // blocks until Quit
		return
	}

	// No tray (macOS, where the menu bar app is the tray): exit once the page
	// has been closed for a while, so launches do not pile up processes.
	for range time.Tick(time.Minute) {
		if time.Since(time.Unix(s.lastSeen.Load(), 0)) > 15*time.Minute {
			return
		}
	}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("POST /api/action", s.action)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		s.lastSeen.Store(time.Now().Unix())
		mux.ServeHTTP(w, r)
	})
}

func (s *server) authed(r *http.Request) bool {
	c, err := r.Cookie("ips_session")
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) == 1
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if t := r.URL.Query().Get("t"); t != "" {
		if subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "ips_session", Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther) // keep the token out of history
		return
	}
	if !s.authed(r) {
		http.Error(w, "請從系統匣或選單列重新開啟主控台", http.StatusForbidden)
		return
	}
	page, _ := uiFS.ReadFile("ui/index.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	if !s.authed(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	js, err := s.agent.Status(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(js)
}

func (s *server) action(w http.ResponseWriter, r *http.Request) {
	if !s.authed(r) || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		Verb   string `json:"verb"`
		Target string `json:"target"`
		TTL    int    `json:"ttl"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "格式錯誤"})
		return
	}
	act, err := ParseAction(req.Verb, req.Target, req.TTL, req.Reason)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	js, err := s.agent.Run(r.Context(), act)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(js)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// The running console's URL, readable only by this user, so a second launch
// can reopen it rather than start a duplicate.
func consoleFile() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "SecurityOneIPS", "console.url")
}

func rememberConsole(url string) {
	p := consoleFile()
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(url), 0o600)
}

func forgetConsole() { os.Remove(consoleFile()) }

func runningConsole() (string, bool) {
	b, err := os.ReadFile(consoleFile())
	if err != nil {
		return "", false
	}
	url := strings.TrimSpace(string(b))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.Replace(url, "/?t=", "/api/status?probe=", 1), nil)
	if req == nil {
		return "", false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	return url, resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusOK
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func fatal(err error) {
	showError(err.Error())
	os.Exit(1)
}
