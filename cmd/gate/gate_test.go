package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[
 {"ruleId":"G304","level":"error","message":{"text":"file inclusion"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///src/cmd/ssec/main.go"}}}]},
 {"ruleId":"G104","level":"note","message":{"text":"unhandled error"}}
]}]}`

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGate(t *testing.T) {
	dir := t.TempDir()
	today := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	res := write(t, dir, "gosec.sarif", sarif)
	none := filepath.Join(dir, "missing.json")

	cases := []struct {
		name, exceptions string
		want             int
		mustSay          string
	}{
		{"error blocks, note does not", "", 1, "1 blocking"},
		{"valid exception clears it", `[{"tool":"GoSec","rule":"G304","path":"cmd/","reason":"path from flag","expires":"2027-01-31"}]`, 0, "0 blocking"},
		{"path prefix must match", `[{"tool":"gosec","rule":"G304","path":"internal/","reason":"x","expires":"2027-01-31"}]`, 1, "UNUSED"},
		{"expired fails", `[{"tool":"gosec","rule":"G304","reason":"x","expires":"2026-12-15"}]`, 1, "expired"},
		{"over 90 days fails", `[{"tool":"gosec","rule":"G304","reason":"x","expires":"2027-06-01"}]`, 1, "90 days"},
		{"no reason fails", `[{"tool":"gosec","rule":"G304","reason":" ","expires":"2027-01-31"}]`, 1, "reason"},
		{"unknown key rejected", `[{"tool":"gosec","rule":"G304","reason":"x","expires":"2027-01-31","paht":"cmd/"}]`, 2, "unknown field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exc := none
			if c.exceptions != "" {
				exc = write(t, dir, "exc.json", c.exceptions)
			}
			var out strings.Builder
			if got := runCheck(&out, exc, []string{res}, today); got != c.want || !strings.Contains(out.String(), c.mustSay) {
				t.Fatalf("exit %d (want %d), output:\n%s", got, c.want, out.String())
			}
		})
	}

	t.Run("crashed scanner is not clean", func(t *testing.T) {
		var out strings.Builder
		if runCheck(&out, none, []string{write(t, dir, "empty.sarif", "")}, today) != 1 {
			t.Fatal("empty SARIF must fail")
		}
	})
}

func TestNormalize(t *testing.T) {
	p := write(t, t.TempDir(), "staticcheck.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Staticcheck"}}}]}`)
	if err := normalizeSARIF(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"results":[]`) {
		t.Fatalf("results array not added: %s", raw)
	}
	if rs, err := readSARIF(p); err != nil || len(rs) != 0 {
		t.Fatalf("normalized file must still parse clean: %v %v", rs, err)
	}
}
