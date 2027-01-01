package main

// One-click nginx migration: `yingshield migrate nginx -from
// /etc/nginx/nginx.conf [-out yingshield.json] [-into yingshield.json]`.
//
// The migration is read-only against nginx: the source tree is
// parsed, a preview report is printed (accepted/rejected sites,
// supported vs unsupported directives with reasons, certificate
// checks, community-quota rejections), and only an explicit -out
// or -into writes a YingShield config. Nothing is applied to the
// running process and the original nginx configuration is never
// modified.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/nginxmig"
)

func runMigrate(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "nginx" {
		return fmt.Errorf("usage: yingshield migrate nginx -from <nginx.conf> [-out <yingshield.json>] [-into <existing.json>] [-allow-cross-root] [-allow-self-signed] [-json]")
	}
	fs := flag.NewFlagSet("migrate nginx", flag.ContinueOnError)
	fs.SetOutput(stdout)
	from := fs.String("from", "", "path to the existing nginx.conf")
	out := fs.String("out", "", "write a new YingShield config to this path (preview only when empty)")
	into := fs.String("into", "", "merge migrated zones into this existing YingShield config file")
	allowCrossRoot := fs.Bool("allow-cross-root", false, "allow include/ssl_certificate outside the nginx.conf directory (trusted local migration; cross-root reads are reported)")
	allowSelfSigned := fs.Bool("allow-self-signed", false, "do not reject self-signed site certificates in the report (default: rejected, use ACME)")
	asJSON := fs.Bool("json", false, "print the full migration report as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if *from == "" {
		return fmt.Errorf("migrate nginx: -from <nginx.conf> is required")
	}
	if *out != "" && *into != "" {
		return fmt.Errorf("migrate nginx: -out and -into are mutually exclusive")
	}
	opts := nginxmig.ParseOptions{AllowSelfSigned: *allowSelfSigned}
	if !*allowCrossRoot {
		opts.ConfineToRoot = true
	}
	report, err := nginxmig.ParseFileWithOptions(*from, opts)
	if err != nil {
		return fmt.Errorf("migrate nginx: %w", err)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		printMigrationPreview(stdout, report)
	}
	if *out == "" && *into == "" {
		fmt.Fprintln(stdout, "\nPreview only: nothing written. Re-run with -out <file> to write a YingShield config, or -into <file> to merge into an existing one.")
		return nil
	}
	target := *out
	cfg := config.Defaults()
	if *into != "" {
		target = *into
		existing, err := config.LoadWithDecoyTuning(*into, runtimeDecoyTuning)
		if err != nil {
			return fmt.Errorf("migrate nginx: load existing config: %w", err)
		}
		cfg = existing
	}
	// Diff preview against what is already configured.
	existingHosts := map[string]bool{}
	for _, z := range cfg.Zones {
		for _, s := range z.Sites {
			existingHosts[s.Host] = true
		}
	}
	for _, z := range report.Zones {
		for _, s := range z.Sites {
			if existingHosts[s.Host] {
				fmt.Fprintf(stdout, "diff: site %s already configured, will be replaced by migrated definition\n", s.Host)
			} else {
				fmt.Fprintf(stdout, "diff: + site %s (zone %s)\n", s.Host, z.Zone)
			}
		}
	}
	cfg.Zones = report.Zones
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("migrate nginx: migrated config does not validate, nothing written: %w", err)
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(target, data, 0o600); err != nil {
		return fmt.Errorf("migrate nginx: write %s: %w", target, err)
	}
	fmt.Fprintf(stdout, "Wrote %s (%d zone(s)). Original nginx configuration untouched. Review, then start YingShield with -config %s\n", target, len(cfg.Zones), target)
	return nil
}

func printMigrationPreview(w io.Writer, report *nginxmig.Report) {
	fmt.Fprintf(w, "nginx migration preview\nSource files (%d): %s\n\n", len(report.SourceFiles), strings.Join(report.SourceFiles, ", "))
	accepted, rejected := 0, 0
	for _, s := range report.Sites {
		if s.Rejected {
			rejected++
			fmt.Fprintf(w, "  REJECTED %s — %s\n", s.Host, s.RejectReason)
		} else {
			accepted++
			fmt.Fprintf(w, "  site %s\n", s.Host)
		}
		if s.CertCheck != nil && s.CertCheck.Checked && s.CertCheck.Rejected {
			fmt.Fprintf(w, "    certificate rejected for enablement: %s (ACME can issue a real one)\n", s.CertCheck.Reason)
		}
	}
	fmt.Fprintf(w, "\nSites: %d accepted, %d rejected (community edition: 1 zone / 10 hostnames, no wildcards; over-limit creations are rejected individually)\n", accepted, rejected)
	byClass := map[string]int{}
	for _, m := range report.Matrix {
		if m.Occurrences > 0 {
			byClass[string(m.Class)]++
		}
	}
	classes := make([]string, 0, len(byClass))
	for c := range byClass {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	fmt.Fprintf(w, "Directives in this configuration by support class:")
	for _, c := range classes {
		fmt.Fprintf(w, " %s=%d", c, byClass[c])
	}
	fmt.Fprintf(w, " (full matrix: %d directives; use -json for every entry)\n", len(report.Matrix))
	if len(report.Unsupported) > 0 {
		fmt.Fprintf(w, "\nUnsupported / workaround directives (%d occurrences, nothing silently dropped):\n", len(report.Unsupported))
		for _, n := range report.Unsupported {
			fmt.Fprintf(w, "  %s (%s, %s:%d) — %s\n", n.Directive, n.Context, n.File, n.Line, n.Note)
		}
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warning)
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".yingshield-migrate-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ownListenerDialGuard refuses upstream dials to YingShield's own
// listeners (proxy, TLS, panel) on loopback/unspecified addresses:
// a migrated or mistyped upstream, or DNS rebinding, must not turn
// the WAF into a loop or publish the panel. Legitimate local
// upstreams on other ports are unaffected.
func ownListenerDialGuard(cfg *config.Config) func(ip netip.Addr, port int) bool {
	ownPorts := map[int]bool{}
	for _, addr := range []string{cfg.Listen, cfg.TLSListen, cfg.PanelListen} {
		if addr == "" {
			continue
		}
		if _, portStr, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(portStr); err == nil {
				ownPorts[n] = true
			}
		}
	}
	return func(ip netip.Addr, port int) bool {
		if !ownPorts[port] {
			return true
		}
		return !(ip.IsLoopback() || ip.IsUnspecified())
	}
}
