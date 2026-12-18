// Command gate turns scanner output into one pass/fail decision.
//
// Every scanner in check.sh writes SARIF. gate reads those files, removes
// results covered by a valid exception and fails if anything is left, if an
// exception is expired or malformed, or if a SARIF file is unreadable (a
// crashed scanner must not look like a clean one).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const usage = `gate - apply security exceptions to SARIF results

Usage:
  gate check [-exceptions FILE] RESULT.sarif...   fail on unexcepted results
  gate audit FILE...                              list exceptions and expiry
  gate normalize [-exceptions FILE] RESULT.sarif... add missing "results" arrays (GitHub upload needs them)
                                                  and mark excepted results as suppressed

Exceptions file (JSON array), max lifetime 90 days:
  [{"tool": "gosec", "rule": "G304", "path": "cmd/", "reason": "...", "expires": "2027-03-15"}]
`

const maxLifetime = 90 * 24 * time.Hour

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	switch os.Args[1] {
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		excPath := fs.String("exceptions", ".security/exceptions.json", "exceptions file; missing file = no exceptions")
		_ = fs.Parse(os.Args[2:])
		os.Exit(runCheck(os.Stdout, *excPath, fs.Args(), today))
	case "audit":
		os.Exit(runAudit(os.Stdout, os.Args[2:], today))
	case "normalize":
		fs := flag.NewFlagSet("normalize", flag.ExitOnError)
		excPath := fs.String("exceptions", "", "mark results these exceptions cover as suppressed")
		_ = fs.Parse(os.Args[2:])
		var exceptions []*Exception
		if *excPath != "" {
			var err error
			if exceptions, err = loadExceptions(*excPath); err != nil {
				fmt.Fprintln(os.Stderr, "gate:", err)
				os.Exit(2)
			}
		}
		for _, p := range fs.Args() {
			if err := normalizeSARIF(p, exceptions, today); err != nil {
				fmt.Fprintf(os.Stderr, "gate: %s: %v\n", p, err)
				os.Exit(2)
			}
		}
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

type Exception struct {
	Tool    string `json:"tool"`
	Rule    string `json:"rule"`
	Path    string `json:"path,omitempty"` // prefix; empty = any path
	Reason  string `json:"reason"`
	Expires string `json:"expires"` // YYYY-MM-DD, inclusive
	used    bool
}

// problem returns why an exception is unusable, or "" if valid today.
func (e Exception) problem(today time.Time) string {
	if e.Tool == "" || e.Rule == "" || strings.TrimSpace(e.Reason) == "" {
		return "tool, rule and reason are required"
	}
	exp, err := time.Parse("2006-01-02", e.Expires)
	switch {
	case err != nil:
		return "expires must be YYYY-MM-DD"
	case exp.Before(today):
		return "expired on " + e.Expires
	case exp.Sub(today) > maxLifetime:
		return "expires more than 90 days ahead"
	}
	return ""
}

func (e Exception) covers(r Result) bool {
	return strings.EqualFold(e.Tool, r.Tool) && e.Rule == r.Rule && strings.HasPrefix(r.Path, e.Path)
}

func loadExceptions(path string) ([]*Exception, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Exception
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields() // a typo in a key must not silently widen an exception
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

func runCheck(w io.Writer, excPath string, sarifPaths []string, today time.Time) int {
	if len(sarifPaths) == 0 {
		fmt.Fprintln(w, "gate: no SARIF files given")
		return 2
	}
	exceptions, err := loadExceptions(excPath)
	if err != nil {
		fmt.Fprintln(w, "gate:", err)
		return 2
	}
	failed := false
	for _, e := range exceptions {
		if p := e.problem(today); p != "" {
			fmt.Fprintf(w, "BAD EXCEPTION  %s %s: %s\n", e.Tool, e.Rule, p)
			failed = true
		}
	}

	var results []Result
	for _, p := range sarifPaths {
		rs, err := readSARIF(p)
		if err != nil {
			fmt.Fprintf(w, "UNREADABLE     %s: %v\n", p, err)
			failed = true
			continue
		}
		results = append(results, rs...)
	}

	blocking := 0
	for _, r := range results {
		if exc := match(exceptions, r, today); exc != nil {
			exc.used = true
			continue
		}
		if r.Level == "note" || r.Level == "none" {
			continue
		}
		blocking++
		fmt.Fprintf(w, "%-14s %s %s %s\n               %s\n", strings.ToUpper(r.Level), r.Tool, r.Rule, r.Path, r.Message)
	}
	for _, e := range exceptions {
		if !e.used && e.problem(today) == "" {
			fmt.Fprintf(w, "UNUSED         %s %s %s: remove it\n", e.Tool, e.Rule, e.Path)
		}
	}
	fmt.Fprintf(w, "gate: %d results, %d blocking, %d exceptions\n", len(results), blocking, len(exceptions))
	if failed || blocking > 0 {
		return 1
	}
	return 0
}

func match(exceptions []*Exception, r Result, today time.Time) *Exception {
	for _, e := range exceptions {
		if e.problem(today) == "" && e.covers(r) {
			return e
		}
	}
	return nil
}

func runAudit(w io.Writer, paths []string, today time.Time) int {
	status := 0
	for _, p := range paths {
		list, err := loadExceptions(p)
		if err != nil {
			fmt.Fprintln(w, "gate:", err)
			status = 2
			continue
		}
		for _, e := range list {
			state := "ok"
			if prob := e.problem(today); prob != "" {
				state, status = prob, 1
			} else if exp, _ := time.Parse("2006-01-02", e.Expires); exp.Sub(today) <= 14*24*time.Hour {
				state = "expires soon"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", p, e.Tool, e.Rule, e.Expires, state, e.Reason)
		}
	}
	return status
}
