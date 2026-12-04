package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Agent runs the PHP agent's `ids:ips` command. Every value that reaches a
// command line is validated here first — IPs and CIDRs are re-rendered from
// their parsed form, and the free-text reason is reduced to a safe alphabet —
// because the privileged path below hands these to a shell (macOS) or
// PowerShell (Windows) running as an administrator.
type Agent struct {
	Dir string
	PHP string
}

func NewAgent(dir string) (*Agent, error) {
	if dir == "" {
		dir = defaultAgentDir()
	}
	if _, err := os.Stat(filepath.Join(dir, "artisan")); err != nil {
		return nil, fmt.Errorf("找不到 agent：%s 底下沒有 artisan", dir)
	}
	php, err := findPHP()
	if err != nil {
		return nil, err
	}
	return &Agent{Dir: dir, PHP: php}, nil
}

func defaultAgentDir() string {
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		for _, d := range []string{filepath.Join(pf, "SecurityOneIDS"), `C:\SecurityOneIDS`} {
			if _, err := os.Stat(filepath.Join(d, "artisan")); err == nil {
				return d
			}
		}
		return filepath.Join(pf, "SecurityOneIDS")
	}
	return "/opt/security-one-ids"
}

func findPHP() (string, error) {
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{`C:\php\php.exe`, `C:\tools\php\php.exe`, `C:\Program Files\PHP\php.exe`, `C:\xampp\php\php.exe`}
	} else {
		candidates = []string{"/opt/homebrew/bin/php", "/usr/local/bin/php", "/usr/bin/php"}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	if p, err := exec.LookPath("php"); err == nil {
		return p, nil
	}
	return "", errors.New("找不到 PHP")
}

// Status reads without privileges: the state file is world-readable and the
// firewall is not read back (`--no-live`), so this never prompts.
func (a *Agent) Status(ctx context.Context) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.PHP, "artisan", "ids:ips", "status", "--json", "--no-live")
	cmd.Dir = a.Dir
	hideWindow(cmd)
	out, err := cmd.Output()
	if js := extractJSON(out); js != nil {
		return js, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ids:ips status 失敗：%v", err)
	}
	return nil, errors.New("ids:ips status 沒有回傳 JSON")
}

// Action is one change to the IPS, already validated.
type Action struct {
	Verb   string // block | unblock | allow | disallow
	Target string // canonical IP or CIDR
	TTL    int
	Reason string
}

func ParseAction(verb, target string, ttl int, reason string) (Action, error) {
	switch verb {
	case "block", "unblock":
		addr, err := netip.ParseAddr(strings.TrimSpace(target))
		if err != nil {
			return Action{}, errors.New("不是有效的 IP 位址")
		}
		target = addr.Unmap().String()
	case "allow", "disallow":
		t := strings.TrimSpace(target)
		if p, err := netip.ParsePrefix(t); err == nil {
			target = p.Masked().String()
		} else if addr, err := netip.ParseAddr(t); err == nil {
			target = addr.Unmap().String()
		} else {
			return Action{}, errors.New("不是有效的 IP 或 CIDR")
		}
	default:
		return Action{}, errors.New("未知的動作")
	}
	if ttl <= 0 {
		ttl = 3600
	}
	if ttl > 30*86400 {
		ttl = 30 * 86400
	}
	return Action{Verb: verb, Target: target, TTL: ttl, Reason: cleanReason(reason)}, nil
}

// cleanReason keeps letters (any script), digits, spaces and a little
// punctuation, and caps the length. Quoting would also do, but a reason with
// no quote characters in it cannot break out of any quoting.
func cleanReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '.' || r == ',' || r == '-' || r == '_' || r == ':' || r == '/' || r == '(' || r == ')':
			b.WriteRune(r)
		case r > 0x2E7F && r != 0xFEFF: // CJK and beyond; no ASCII metacharacters live here
			b.WriteRune(r)
		}
		if b.Len() > 200 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// Args is the artisan argument list for the action.
func (x Action) Args() []string {
	args := []string{"artisan", "ids:ips", x.Verb, x.Target, "--json"}
	if x.Verb == "block" {
		args = append(args, "--ttl="+strconv.Itoa(x.TTL))
	}
	if (x.Verb == "block" || x.Verb == "allow") && x.Reason != "" {
		args = append(args, "--reason="+x.Reason)
	}
	return args
}

// Run performs the action with administrator rights, through the OS's own
// prompt, and returns the command's JSON answer.
func (a *Agent) Run(ctx context.Context, x Action) (json.RawMessage, error) {
	out, err := runElevated(ctx, a, x.Args())
	if js := extractJSON(out); js != nil {
		return js, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("沒有回傳結果：%s", strings.TrimSpace(string(out)))
}

// extractJSON finds the JSON document in command output that may carry PHP
// warnings or a BOM in front of it.
func extractJSON(out []byte) json.RawMessage {
	s := strings.TrimPrefix(string(out), "\xEF\xBB\xBF")
	i := strings.Index(s, "{")
	j := strings.LastIndex(s, "}")
	if i < 0 || j < i {
		return nil
	}
	raw := json.RawMessage(s[i : j+1])
	if !json.Valid(raw) {
		return nil
	}
	return raw
}
