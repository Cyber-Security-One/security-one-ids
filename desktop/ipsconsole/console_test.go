package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestParseActionCanonicalisesAndRejects(t *testing.T) {
	cases := []struct {
		verb, target, want string
		ok                 bool
	}{
		{"block", " 203.0.113.9 ", "203.0.113.9", true},
		{"block", "::ffff:203.0.113.9", "203.0.113.9", true},
		{"block", "2001:DB8::9", "2001:db8::9", true},
		{"block", "203.0.113.0/24", "", false}, // block takes one address
		{"block", "203.0.113.9; rm -rf /", "", false},
		{"block", "$(reboot)", "", false},
		{"allow", "198.51.100.77/24", "198.51.100.0/24", true},
		{"allow", "198.51.100.7", "198.51.100.7", true},
		{"allow", "198.51.100.0/33", "", false},
		{"flush", "1.2.3.4", "", false}, // not offered from the console
	}
	for _, c := range cases {
		got, err := ParseAction(c.verb, c.target, 0, "")
		if (err == nil) != c.ok {
			t.Errorf("%s %q: ok=%v err=%v", c.verb, c.target, c.ok, err)
			continue
		}
		if c.ok && got.Target != c.want {
			t.Errorf("%s %q: got %q want %q", c.verb, c.target, got.Target, c.want)
		}
	}
}

func TestReasonCannotCarryMetacharacters(t *testing.T) {
	got := cleanReason(`合作夥伴 "x'; $(rm -rf /) ` + "`id`" + ` & | > < \ 測試`)
	for _, bad := range []string{`"`, `'`, "$", "`", "&", "|", ">", "<", `\`, ";"} {
		if strings.Contains(got, bad) {
			t.Fatalf("reason kept %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "合作夥伴") || !strings.Contains(got, "測試") {
		t.Fatalf("reason lost its text: %q", got)
	}
}

func TestActionArgsTTLClamped(t *testing.T) {
	a, _ := ParseAction("block", "203.0.113.9", 999999999, "x")
	if strings.Join(a.Args(), " ") != "artisan ids:ips block 203.0.113.9 --json --ttl=2592000 --reason=x" {
		t.Fatal(a.Args())
	}
}

func TestExtractJSONSkipsWarningsAndBOM(t *testing.T) {
	js := extractJSON([]byte("\xEF\xBB\xBFPHP Warning: something\n{\"success\":true}\n"))
	if string(js) != `{"success":true}` {
		t.Fatalf("%s", js)
	}
	if extractJSON([]byte("no json here")) != nil {
		t.Fatal("invented JSON")
	}
}

func testServer(t *testing.T) (*server, http.Handler) {
	dir := "/opt/security-one-ids"
	php := "/usr/bin/php"
	if _, err := os.Stat(dir + "/artisan"); err != nil {
		t.Skip("agent not installed here")
	}
	s := &server{agent: &Agent{Dir: dir, PHP: php}, token: "tok123", host: "127.0.0.1:47815"}
	return s, s.routes()
}

func TestForeignHostIsRefused(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest("GET", "http://evil.example/?t=tok123", nil)
	req.Host = "evil.example:47815" // DNS rebinding: right IP, wrong name
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestTokenBecomesStrictCookieAndLeavesTheURL(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest("GET", "http://127.0.0.1:47815/?t=tok123", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	c := rec.Result().Cookies()
	if len(c) != 1 || c[0].SameSite != http.SameSiteStrictMode || !c[0].HttpOnly {
		t.Fatalf("cookie %+v", c)
	}

	bad := httptest.NewRequest("GET", "http://127.0.0.1:47815/?t=wrong", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bad)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token got %d", rec.Code)
	}
}

func TestWritesNeedCookieAndJSON(t *testing.T) {
	_, h := testServer(t)
	body := `{"verb":"block","target":"203.0.113.9"}`

	noCookie := httptest.NewRequest("POST", "http://127.0.0.1:47815/api/action", strings.NewReader(body))
	noCookie.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, noCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no cookie got %d", rec.Code)
	}

	form := httptest.NewRequest("POST", "http://127.0.0.1:47815/api/action", strings.NewReader("verb=block&target=203.0.113.9"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "ips_session", Value: "tok123"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, form)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site form got %d", rec.Code)
	}

	invalid := httptest.NewRequest("POST", "http://127.0.0.1:47815/api/action", strings.NewReader(`{"verb":"block","target":"1.2.3.4;id"}`))
	invalid.Header.Set("Content-Type", "application/json")
	invalid.AddCookie(&http.Cookie{Name: "ips_session", Value: "tok123"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, invalid)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid target got %d", rec.Code)
	}
}

// Reads the real agent on this host — unprivileged, no firewall touched.
func TestStatusFromTheRealAgent(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest("GET", "http://127.0.0.1:47815/api/status", nil)
	req.AddCookie(&http.Cookie{Name: "ips_session", Value: "tok123"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enforcer"`) {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestIndexIsServedOnlyWithSession(t *testing.T) {
	_, h := testServer(t)
	req := httptest.NewRequest("GET", "http://127.0.0.1:47815/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d", rec.Code)
	}
	req.AddCookie(&http.Cookie{Name: "ips_session", Value: "tok123"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Security One IPS") {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestIconIsAValidICO(t *testing.T) {
	ico := shieldICO(1, 2, 3)
	if len(ico) < 22 || ico[2] != 1 || ico[4] != 1 || string(ico[22:26]) != "\x89PNG" {
		t.Fatal("not an ICO wrapping a PNG")
	}
}
