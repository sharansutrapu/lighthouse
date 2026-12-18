package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const lhctlVersion = "1.0.0"

type cliConfig struct {
	URL                string
	Token              string
	JSON               bool
	InsecureSkipVerify bool
	Out                io.Writer
	Err                io.Writer
}

func main() {
	code := runCLI(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lhctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", os.Getenv("LH_URL"), "LightHouse base URL (or LH_URL)")
	token := fs.String("token", os.Getenv("LH_TOKEN"), "Personal access token (or LH_TOKEN)")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	insecure := fs.Bool("insecure-skip-verify", false, "Skip TLS certificate verification")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		printUsage(stdout)
		return 0
	}

	cfg := cliConfig{
		URL:                strings.TrimRight(strings.TrimSpace(*baseURL), "/"),
		Token:              strings.TrimSpace(*token),
		JSON:               *asJSON,
		InsecureSkipVerify: *insecure,
		Out:                stdout,
		Err:                stderr,
	}

	if rest[0] == "version" {
		fmt.Fprintf(stdout, "lhctl %s\n", lhctlVersion)
		return 0
	}
	if cfg.URL == "" {
		fmt.Fprintln(stderr, "error: --url or LH_URL is required")
		return 2
	}

	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify}, //nolint:gosec
		},
	}

	if err := dispatch(cfg, hc, rest); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `lhctl — LightHouse CLI

Usage:
  lhctl [--url URL] [--token PAT] [--json] [--insecure-skip-verify] <command>

Commands:
  containers ls|start|stop|restart|logs [--tail N] <id>
  ops ls|run <id> [k=v ...] [--dry-run]
  attention ls|ack <id>|snooze <id> [duration]
  stacks ls|deploy <id>|stop <id>
  gitops ls|sync <id>
  backup ls|run
  users ls
  audit tail
  doctor
  version`)
}

func dispatch(cfg cliConfig, hc *http.Client, args []string) error {
	switch args[0] {
	case "containers":
		return cmdContainers(cfg, hc, args[1:])
	case "ops":
		return cmdOps(cfg, hc, args[1:])
	case "attention":
		return cmdAttention(cfg, hc, args[1:])
	case "stacks":
		return cmdStacks(cfg, hc, args[1:])
	case "gitops":
		return cmdGitops(cfg, hc, args[1:])
	case "backup":
		return cmdBackup(cfg, hc, args[1:])
	case "users":
		return doAndPrint(cfg, hc, http.MethodGet, "/api/users", nil)
	case "audit":
		return doAndPrint(cfg, hc, http.MethodGet, "/api/audit?limit=50", nil)
	case "doctor":
		return doAndPrint(cfg, hc, http.MethodGet, "/api/admin/doctor", nil)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func cmdContainers(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/containers", nil)
	}
	sub := args[0]
	if sub == "logs" {
		tail := "100"
		id := ""
		for i := 1; i < len(args); i++ {
			if args[i] == "--tail" && i+1 < len(args) {
				tail = args[i+1]
				i++
			} else if !strings.HasPrefix(args[i], "-") {
				id = args[i]
			}
		}
		if id == "" {
			return fmt.Errorf("container id required")
		}
		return doAndPrint(cfg, hc, http.MethodGet, fmt.Sprintf("/api/containers/%s/logs?tail=%s", url.PathEscape(id), url.QueryEscape(tail)), nil)
	}
	if len(args) < 2 {
		return fmt.Errorf("container id required")
	}
	if sub != "start" && sub != "stop" && sub != "restart" {
		return fmt.Errorf("unknown containers subcommand %q", sub)
	}
	return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/containers/%s/action", url.PathEscape(args[1])), map[string]string{"action": sub})
}

func cmdOps(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/ops", nil)
	}
	if args[0] == "run" && len(args) >= 2 {
		opID := args[1]
		params := map[string]string{}
		dryRun := false
		for _, a := range args[2:] {
			if a == "--dry-run" {
				dryRun = true
				continue
			}
			if kv := strings.SplitN(a, "=", 2); len(kv) == 2 {
				params[kv[0]] = kv[1]
			}
		}
		return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/ops/%s/run", url.PathEscape(opID)), map[string]interface{}{
			"params":  params,
			"dry_run": dryRun,
		})
	}
	return fmt.Errorf("usage: ops ls | ops run <id> [k=v ...] [--dry-run]")
}

func cmdAttention(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/attention", nil)
	}
	if len(args) < 2 {
		return fmt.Errorf("attention id required")
	}
	switch args[0] {
	case "ack":
		return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/attention/%s/ack", url.PathEscape(args[1])), map[string]string{})
	case "snooze":
		dur := "1h"
		if len(args) >= 3 {
			dur = args[2]
		}
		return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/attention/%s/snooze", url.PathEscape(args[1])), map[string]string{"duration": dur})
	default:
		return fmt.Errorf("unknown attention subcommand %q", args[0])
	}
}

func cmdStacks(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/stacks", nil)
	}
	if len(args) < 2 {
		return fmt.Errorf("stack id required")
	}
	switch args[0] {
	case "deploy", "stop":
		return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/stacks/%s/%s", url.PathEscape(args[1]), args[0]), map[string]string{})
	default:
		return fmt.Errorf("unknown stacks subcommand %q", args[0])
	}
}

func cmdGitops(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/gitops/projects", nil)
	}
	if args[0] == "sync" && len(args) >= 2 {
		return doAndPrint(cfg, hc, http.MethodPost, fmt.Sprintf("/api/gitops/projects/%s/sync", url.PathEscape(args[1])), map[string]string{})
	}
	return fmt.Errorf("usage: gitops ls | gitops sync <id>")
}

func cmdBackup(cfg cliConfig, hc *http.Client, args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		return doAndPrint(cfg, hc, http.MethodGet, "/api/backup/list", nil)
	}
	if args[0] == "run" {
		return doAndPrint(cfg, hc, http.MethodPost, "/api/backup/run", map[string]string{})
	}
	return fmt.Errorf("usage: backup ls | backup run")
}

func doAndPrint(cfg cliConfig, hc *http.Client, method, path string, body interface{}) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, cfg.URL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if cfg.JSON {
		fmt.Fprintln(cfg.Out, string(raw))
		return nil
	}

	var parsed interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		fmt.Fprintln(cfg.Out, string(raw))
		return nil
	}
	tw := tabwriter.NewWriter(cfg.Out, 0, 2, 2, ' ', 0)
	switch v := parsed.(type) {
	case []interface{}:
		for _, item := range v {
			fmt.Fprintf(tw, "%v\n", item)
		}
	case map[string]interface{}:
		for k, val := range v {
			fmt.Fprintf(tw, "%s\t%v\n", k, val)
		}
	default:
		fmt.Fprintf(tw, "%v\n", v)
	}
	return tw.Flush()
}
