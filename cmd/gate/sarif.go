package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// dig walks nested JSON objects; nil when a key is missing.
func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// Result is the part of a SARIF result the gate decides on.
type Result struct {
	Tool, Rule, Level, Path, Message string
}

// Only the SARIF 2.1.0 fields gate needs.
type sarifLog struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func readSARIF(path string) ([]Result, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, err
	}
	if log.Version == "" {
		return nil, errors.New("not a SARIF log (no version)")
	}
	var out []Result
	for _, run := range log.Runs {
		tool := strings.ToLower(run.Tool.Driver.Name)
		for _, r := range run.Results {
			level := r.Level
			if level == "" {
				level = "warning" // SARIF default
			}
			path := ""
			if len(r.Locations) > 0 {
				path = repoPath(r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			}
			out = append(out, Result{Tool: tool, Rule: r.RuleID, Level: level, Path: path, Message: firstLine(r.Message.Text)})
		}
	}
	return out, nil
}

// repoPath turns a scanner's URI into a repo-relative path ("/src/" is
// where the toolbox mounts the repo).
func repoPath(uri string) string {
	p := strings.TrimPrefix(uri, "file://")
	return strings.TrimPrefix(strings.TrimPrefix(p, "/src/"), "./")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// normalizeSARIF prepares a SARIF file for GitHub code scanning:
//   - adds an empty "results" array to runs that omit it (staticcheck does
//     when clean): SARIF allows it, GitHub rejects it;
//   - marks results a valid exception covers as suppressed (kind external,
//     status accepted, the exception's reason as justification), so code
//     scanning agrees with the gate instead of reopening excepted findings.
//
// Other fields pass through untouched.
func normalizeSARIF(path string, exceptions []*Exception, today time.Time) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var log map[string]any
	if err := json.Unmarshal(raw, &log); err != nil {
		return err
	}
	runs, _ := log["runs"].([]any)
	changed := false
	for _, r := range runs {
		run, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if run["results"] == nil {
			run["results"] = []any{}
			changed = true
		}
		tool := strings.ToLower(str(dig(run, "tool", "driver", "name")))
		results, _ := run["results"].([]any)
		for _, x := range results {
			res, ok := x.(map[string]any)
			if !ok || res["suppressions"] != nil {
				continue
			}
			locs, _ := res["locations"].([]any)
			var loc any
			if len(locs) > 0 {
				loc = locs[0]
			}
			rr := Result{Tool: tool, Rule: str(res["ruleId"]), Path: repoPath(str(dig(loc, "physicalLocation", "artifactLocation", "uri")))}
			if exc := match(exceptions, rr, today); exc != nil {
				res["suppressions"] = []any{map[string]any{"kind": "external", "status": "accepted", "justification": exc.Reason}}
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	out, err := json.Marshal(log)
	if err != nil {
		return err
	}
	// Keep the scanner's mode: the CI runner (another uid) must still read it.
	return os.WriteFile(path, out, info.Mode().Perm())
}
