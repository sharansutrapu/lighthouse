package main

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

const logsMaxParsedFields = 32

// logsParsedLine holds structured metadata extracted from a single log line.
type logsParsedLine struct {
	Raw       string                 `json:"raw,omitempty"`
	Timestamp string                 `json:"timestamp,omitempty"`
	Body      string                 `json:"body"`
	Level     string                 `json:"level,omitempty"`
	Message   string                 `json:"message,omitempty"`
	Fields    map[string]interface{} `json:"fields,omitempty"`
	IsJSON    bool                   `json:"is_json,omitempty"`
}

// logsLogicalEntry represents one logical log entry after grouping multi-line
// stack traces (Java, Python, Go, Node, or indented continuations).
type logsLogicalEntry struct {
	LineStart int                    `json:"line_start"`
	LineEnd   int                    `json:"line_end"`
	Timestamp string                 `json:"timestamp,omitempty"`
	Level     string                 `json:"level,omitempty"`
	Text      string                 `json:"text"`
	Fields    map[string]interface{} `json:"fields,omitempty"`
	IsJSON    bool                   `json:"is_json,omitempty"`
}

var (
	logsAnsiRe         = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	logsDockerTSRe     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s(.*)$`)
	logsKVLevelRe      = regexp.MustCompile(`(?i)\b(?:level|lvl|severity)=["']?(fatal|panic|crit(?:ical)?|err(?:or)?|warn(?:ing)?|info|notice|debug|trace)["']?`)
	logsSyslogPriRe    = regexp.MustCompile(`^<([0-7])>`)
	logsMarkerErrorRe  = regexp.MustCompile(`(?i)(?:^|[\s\[|:(])(FATAL|PANIC|CRITICAL|ERROR|ERR)(?:$|[\s\]|:),])`)
	logsMarkerWarnRe   = regexp.MustCompile(`(?i)(?:^|[\s\[|:(])(WARNING|WARN)(?:$|[\s\]|:),])`)
	logsMarkerInfoRe   = regexp.MustCompile(`(?i)(?:^|[\s\[|:(])(INFO|NOTICE)(?:$|[\s\]|:),])`)
	logsMarkerDebugRe  = regexp.MustCompile(`(?i)(?:^|[\s\[|:(])(DEBUG|TRACE)(?:$|[\s\]|:),])`)
	logsStackJavaRe    = regexp.MustCompile(`^(?:\s+at\s+\S+|Caused by:\s+|\s+\.\.\.\s+\d+\s+more)`)
	logsStackPythonRe  = regexp.MustCompile(`^(?:Traceback \(most recent call last\):|\s+File ".*", line \d+)`)
	logsStackGoRe      = regexp.MustCompile(`^(?:goroutine \d+ \[|\s+\S+\.go:\d+|created by \S+)`)
	logsStackNodeRe    = regexp.MustCompile(`^\s+at\s+.*(?::\d+:\d+|\(native\))`)
	logsStackIndentRe  = regexp.MustCompile(`^(?:\t+|\s{2,})\S`)
)

func logsStripANSI(s string) string {
	return logsAnsiRe.ReplaceAllString(s, "")
}

func logsNormalizeLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "fatal", "panic", "crit", "critical", "err", "error", "emerg", "alert":
		return "error"
	case "warn", "warning":
		return "warn"
	case "info", "notice":
		return "info"
	case "debug", "trace":
		return "debug"
	default:
		return ""
	}
}

func logsDetectLevel(body string) string {
	clean := logsStripANSI(body)
	if m := logsSyslogPriRe.FindStringSubmatch(clean); len(m) == 2 {
		pri, err := strconv.Atoi(m[1])
		if err == nil {
			switch {
			case pri <= 3:
				return "error"
			case pri == 4:
				return "warn"
			case pri <= 6:
				return "info"
			default:
				return "debug"
			}
		}
	}
	if m := logsKVLevelRe.FindStringSubmatch(clean); len(m) == 2 {
		if lvl := logsNormalizeLevel(m[1]); lvl != "" {
			return lvl
		}
	}
	if logsMarkerErrorRe.MatchString(clean) {
		return "error"
	}
	if logsMarkerWarnRe.MatchString(clean) {
		return "warn"
	}
	if logsMarkerInfoRe.MatchString(clean) {
		return "info"
	}
	if logsMarkerDebugRe.MatchString(clean) {
		return "debug"
	}
	return ""
}

// logsParseLine extracts timestamp, level, message, and JSON fields from a single log line.
func logsParseLine(raw string) logsParsedLine {
	out := logsParsedLine{Raw: raw}
	body := raw
	if m := logsDockerTSRe.FindStringSubmatch(raw); len(m) == 3 {
		out.Timestamp = m[1]
		body = m[2]
	}
	out.Body = body
	out.Message = body

	trimmed := strings.TrimSpace(logsStripANSI(body))
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && len(obj) > 0 {
			out.IsJSON = true
			fields := make(map[string]interface{}, len(obj))
			count := 0
			for k, v := range obj {
				lk := strings.ToLower(k)
				switch lk {
				case "level", "severity", "lvl", "log.level":
					if s, ok := v.(string); ok && out.Level == "" {
						out.Level = logsNormalizeLevel(s)
					}
				case "msg", "message":
					if s, ok := v.(string); ok {
						out.Message = s
					}
				case "time", "timestamp", "ts", "@timestamp":
					if s, ok := v.(string); ok && out.Timestamp == "" {
						out.Timestamp = s
					}
				default:
					if count < logsMaxParsedFields {
						fields[k] = v
						count++
					}
				}
			}
			if len(fields) > 0 {
				out.Fields = fields
			}
		}
	}

	if out.Level == "" {
		out.Level = logsDetectLevel(body)
	}
	return out
}

func logsIsStackContinuation(body string) bool {
	clean := logsStripANSI(body)
	if clean == "" {
		return false
	}
	return logsStackJavaRe.MatchString(clean) ||
		logsStackPythonRe.MatchString(clean) ||
		logsStackGoRe.MatchString(clean) ||
		logsStackNodeRe.MatchString(clean) ||
		logsStackIndentRe.MatchString(clean)
}

func logsIsStackHeader(body string) bool {
	clean := logsStripANSI(body)
	return strings.HasPrefix(clean, "Traceback (most recent call last):") ||
		strings.HasPrefix(clean, "goroutine ")
}

// logsGroupEntries groups consecutive stack-trace continuation lines into the
// preceding logical entry. Line numbers are 1-based.
func logsGroupEntries(lines []string) []logsLogicalEntry {
	entries := make([]logsLogicalEntry, 0, len(lines))
	for i, raw := range lines {
		lineNum := i + 1
		parsed := logsParseLine(raw)
		if len(entries) > 0 && !parsed.IsJSON && !logsIsStackHeader(parsed.Body) && logsIsStackContinuation(parsed.Body) {
			prev := &entries[len(entries)-1]
			prev.LineEnd = lineNum
			prev.Text += "\n" + parsed.Body
			continue
		}
		entries = append(entries, logsLogicalEntry{
			LineStart: lineNum,
			LineEnd:   lineNum,
			Timestamp: parsed.Timestamp,
			Level:     parsed.Level,
			Text:      parsed.Body,
			Fields:    parsed.Fields,
			IsJSON:    parsed.IsJSON,
		})
	}
	return entries
}
