package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
)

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
				path = strings.TrimPrefix(r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "file://")
				path = strings.TrimPrefix(strings.TrimPrefix(path, "/src/"), "./")
			}
			out = append(out, Result{Tool: tool, Rule: r.RuleID, Level: level, Path: path, Message: firstLine(r.Message.Text)})
		}
	}
	return out, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// normalizeSARIF adds an empty "results" array to runs that omit it
// (staticcheck does when clean). SARIF allows the omission; GitHub code
// scanning rejects it. Other fields pass through untouched.
func normalizeSARIF(path string) error {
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
		if run, ok := r.(map[string]any); ok && run["results"] == nil {
			run["results"] = []any{}
			changed = true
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
