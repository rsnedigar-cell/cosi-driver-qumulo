// Command qumulo-doctor provides non-mutating preflight checks, diagnostics,
// and sanitized support-bundle generation for the Qumulo COSI/CSI drivers.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/doctor"
)

// version is the doctor build version; release builds set it with -X main.version.
var version = "1.0.0"

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

const usageText = `Usage:
  qumulo-doctor --version
  qumulo-doctor <preflight|doctor> [flags]
  qumulo-doctor support-bundle [flags]

Subcommands:
  preflight       Run non-mutating version, If-Match, privilege, and TLS checks
  doctor          Run the full non-mutating diagnostic report
  support-bundle  Generate a sanitized deterministic support bundle (.tar.gz)

Common flags:
  --endpoint HOST             Qumulo REST endpoint (or QUMULO_ENDPOINT)
  --rest-port PORT            Qumulo REST port (default 8000 or QUMULO_REST_PORT)
  --token TOKEN               Qumulo access token (or QUMULO_TOKEN); use for GET-only
  --username USER             Qumulo username for session login (or QUMULO_USERNAME)
  --password PASSWORD         Qumulo password for session login (creates a session; or QUMULO_PASSWORD)
  --get-only                  Require a pre-issued token and forbid password session login
  --ca-file PATH              CA bundle PEM file (or QUMULO_CA_FILE)
  --insecure-skip-tls-verify  Disable TLS certificate verification (lab only)
  --probe-bucket NAME         Read-only bucket used for If-Match probing
  --profile cosi|csi|dual     Least-privilege role profile (default cosi)
  --min-version VERSION       Minimum Core version (default 7.2.0)
  --strict                    Treat warnings as failures (TLS1.3 floor, no broad privileges)
  --snapshots                 Require CSI snapshot privileges/features
  --redact-ips                Redact RFC1918/internal IPv4 addresses in support bundles (default true)
  --json                      Emit JSON output
  --version                   Print the qumulo-doctor build version and exit
  --timeout DURATION          Request timeout (default 15s)
  --output PATH               support-bundle output path (default - for stdout)
`

type cliFlags struct {
	endpoint           string
	restPort           string
	token              string
	username           string
	password           string
	caFile             string
	insecureSkipVerify bool
	probeBucket        string
	profile            string
	minVersion         string
	strict             bool
	snapshots          bool
	redactIPs          bool
	jsonOutput         bool
	timeout            time.Duration
	output             string
	getOnly            bool
	showVersion        bool
}

func envDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func bindFlags(fs *flag.FlagSet) *cliFlags {
	f := &cliFlags{}
	fs.StringVar(&f.endpoint, "endpoint", envDefault("QUMULO_ENDPOINT", ""), "Qumulo REST endpoint")
	fs.StringVar(&f.restPort, "rest-port", envDefault("QUMULO_REST_PORT", "8000"), "Qumulo REST port")
	// Secret-bearing flags deliberately default to empty so subcommand help
	// never prints live credentials. Environment fallbacks are applied only
	// after successful parsing when the flag was omitted.
	fs.StringVar(&f.token, "token", "", "Qumulo access token")
	fs.StringVar(&f.username, "username", "", "Qumulo username")
	fs.StringVar(&f.password, "password", "", "Qumulo password")
	fs.StringVar(&f.caFile, "ca-file", envDefault("QUMULO_CA_FILE", ""), "CA bundle PEM file")
	fs.BoolVar(&f.insecureSkipVerify, "insecure-skip-tls-verify", false, "disable TLS verification (lab only)")
	fs.BoolVar(&f.getOnly, "get-only", false, "require a pre-issued token and forbid password session login")
	fs.StringVar(&f.probeBucket, "probe-bucket", "", "read-only bucket for If-Match probing")
	fs.StringVar(&f.probeBucket, "bucket", "", "alias for --probe-bucket")
	fs.StringVar(&f.profile, "profile", "cosi", "least-privilege profile: cosi, csi, or dual")
	fs.StringVar(&f.minVersion, "min-version", "7.2.0", "minimum Qumulo Core version")
	fs.BoolVar(&f.strict, "strict", false, "treat warnings as failures")
	fs.BoolVar(&f.snapshots, "snapshots", false, "require CSI snapshot support and privileges")
	fs.BoolVar(&f.redactIPs, "redact-ips", true, "redact RFC1918/internal IPv4 addresses")
	fs.BoolVar(&f.jsonOutput, "json", false, "emit JSON output")
	fs.BoolVar(&f.showVersion, "version", false, "print the qumulo-doctor build version and exit")
	fs.DurationVar(&f.timeout, "timeout", 15*time.Second, "request timeout")
	fs.StringVar(&f.output, "output", "-", "support-bundle output path")
	fs.StringVar(&f.output, "o", "-", "alias for --output")
	return f
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	// Allow a leading --json before the subcommand.
	leadingJSON := false
	for len(args) > 0 && args[0] == "--json" {
		leadingJSON = true
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	command := args[0]
	switch command {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return exitOK
	case "--version", "-version", "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "--version does not accept additional arguments")
			return exitUsage
		}
		fmt.Fprintf(stdout, "qumulo-doctor %s\n", version)
		return exitOK
	case "preflight", "doctor":
		return runChecks(ctx, command, args[1:], leadingJSON, stdout, stderr)
	case "support-bundle":
		return runSupportBundle(ctx, args[1:], leadingJSON, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n%s", command, usageText)
		return exitUsage
	}
}

func buildProbe(f *cliFlags) (*doctor.HTTPProbe, error) {
	if strings.TrimSpace(f.endpoint) == "" {
		return nil, fmt.Errorf("--endpoint is required (or set QUMULO_ENDPOINT)")
	}
	if f.timeout <= 0 {
		return nil, fmt.Errorf("--timeout must be positive")
	}
	if _, err := doctor.NormalizeProfile(doctor.RoleProfile(f.profile)); err != nil {
		return nil, err
	}
	cfg := doctor.HTTPProbeConfig{
		Endpoint:           f.endpoint,
		RESTPort:           f.restPort,
		Token:              f.token,
		Username:           f.username,
		Password:           f.password,
		CAFile:             f.caFile,
		InsecureSkipVerify: f.insecureSkipVerify,
		Timeout:            f.timeout,
		ProbeBucket:        f.probeBucket,
		GetOnly:            f.getOnly,
		UserAgent:          "qumulo-doctor/" + version,
	}
	return doctor.NewHTTPProbe(cfg)
}

func optionsFromFlags(f *cliFlags) doctor.Options {
	return doctor.Options{
		Profile:          doctor.RoleProfile(f.profile),
		MinimumVersion:   f.minVersion,
		Strict:           f.strict,
		RequireSnapshots: f.snapshots,
		Snapshots:        f.snapshots,
		ProbeBucket:      f.probeBucket,
		RedactIPs:        f.redactIPs,
		Endpoint:         f.endpoint,
	}
}

func parseFlags(command string, args []string, stderr io.Writer) (*cliFlags, int) {
	fs := flag.NewFlagSet("qumulo-doctor "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	f := bindFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK
		}
		return nil, exitUsage
	}
	explicit := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		explicit[fl.Name] = true
	})
	if !explicit["token"] {
		if v := os.Getenv("QUMULO_TOKEN"); v != "" {
			f.token = v
		}
	}
	if !explicit["username"] {
		if v := os.Getenv("QUMULO_USERNAME"); v != "" {
			f.username = v
		}
	}
	if !explicit["password"] {
		if v := os.Getenv("QUMULO_PASSWORD"); v != "" {
			f.password = v
		}
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q for %s\n", fs.Arg(0), command)
		return nil, exitUsage
	}
	return f, -1
}

func safeErrorText(err error) string {
	if err == nil {
		return ""
	}
	return doctor.RedactString(err.Error(), false)
}

func runChecks(ctx context.Context, command string, args []string, leadingJSON bool, stdout, stderr io.Writer) int {
	f, code := parseFlags(command, args, stderr)
	if code >= 0 {
		return code
	}
	if f.showVersion {
		fmt.Fprintf(stdout, "qumulo-doctor %s\n", version)
		return exitOK
	}
	if leadingJSON {
		f.jsonOutput = true
	}
	probe, err := buildProbe(f)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s\n", command, safeErrorText(err))
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	report, err := doctor.RunDoctor(ctx, probe, optionsFromFlags(f))
	if err != nil {
		if f.jsonOutput {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"status": string(doctor.StatusFail), "error": safeErrorText(err)})
		} else {
			fmt.Fprintf(stderr, "%s: %s\n", command, safeErrorText(err))
		}
		return exitFail
	}
	if f.jsonOutput {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "%s: encode report: %s\n", command, safeErrorText(err))
			return exitFail
		}
	} else {
		writeTextReport(stdout, report)
	}
	if report.Status == doctor.StatusFail {
		return exitFail
	}
	if f.strict && report.HasWarn() {
		return exitFail
	}
	return exitOK
}

func writeTextReport(w io.Writer, report *doctor.Report) {
	fmt.Fprintf(w, "Overall: %s\n", strings.ToUpper(string(report.Status)))
	for _, check := range report.Checks {
		fmt.Fprintf(w, "[%s] %s: %s\n", strings.ToUpper(string(check.Status)), check.Name, check.Message)
	}
}

func runSupportBundle(ctx context.Context, args []string, leadingJSON bool, stdout, stderr io.Writer) int {
	f, code := parseFlags("support-bundle", args, stderr)
	if code >= 0 {
		return code
	}
	if f.showVersion {
		fmt.Fprintf(stdout, "qumulo-doctor %s\n", version)
		return exitOK
	}
	if leadingJSON {
		f.jsonOutput = true
	}
	probe, err := buildProbe(f)
	if err != nil {
		fmt.Fprintf(stderr, "support-bundle: %s\n", safeErrorText(err))
		return exitUsage
	}
	runCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	bundleOpts := doctor.SupportBundleOptions{
		Probe:     probe,
		Options:   optionsFromFlags(f),
		RedactIPs: f.redactIPs,
	}
	// Ensure the context timeout is honored by bundle collection itself.
	archive, err := doctor.GenerateSupportBundle(runCtx, bundleOpts)
	if err != nil {
		fmt.Fprintf(stderr, "support-bundle: %s\n", safeErrorText(err))
		return exitFail
	}
	outPath := strings.TrimSpace(f.output)
	if outPath == "" {
		outPath = "-"
	}
	if outPath == "-" {
		if f.jsonOutput {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"status":         "ok",
				"bytes":          len(archive),
				"redact_ips":     f.redactIPs,
				"archive_base64": base64.StdEncoding.EncodeToString(archive),
			})
			return exitOK
		}
		if _, err := stdout.Write(archive); err != nil {
			fmt.Fprintf(stderr, "support-bundle: write output: %s\n", safeErrorText(err))
			return exitFail
		}
		return exitOK
	}
	if err := writePrivateBundleFile(outPath, archive); err != nil {
		fmt.Fprintf(stderr, "support-bundle: write %s: %s\n", outPath, safeErrorText(err))
		return exitFail
	}
	if f.jsonOutput {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"status":     "ok",
			"output":     outPath,
			"bytes":      len(archive),
			"redact_ips": f.redactIPs,
		})
	} else {
		fmt.Fprintf(stdout, "Wrote sanitized support bundle to %s (%d bytes)\n", outPath, len(archive))
	}
	return exitOK
}

// writePrivateBundleFile creates a 0600 temporary file in the destination
// directory and installs it atomically with rename. Renaming over an existing
// path replaces a symlink entry itself rather than following it, and the
// explicit chmod ensures an existing 0644 file cannot retain its permissions.
func writePrivateBundleFile(outPath string, data []byte) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("empty output path")
	}
	dir := filepath.Dir(outPath)
	base := filepath.Base(outPath)
	if base == "" || base == "." || base == string(os.PathSeparator) {
		return fmt.Errorf("invalid output path %q", outPath)
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
