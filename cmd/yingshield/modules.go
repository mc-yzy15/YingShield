package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

var moduleTrustVerifier *modtrust.Verifier

func signedModuleStore(cfg *config.Config, dir string) modstate.Store {
	hostVersion := strings.TrimPrefix(strings.TrimSuffix(version, "-dev"), "v")
	store := modstate.Store{Dir: dir, Verifier: moduleTrustVerifier, HostVersion: hostVersion,
		Report: func(err error) { slog.Warn("signed module runtime disabled", "error", err) }}
	for _, zone := range cfg.Zones {
		store.Bindings = append(store.Bindings, modstate.Binding{Zone: zone.Zone})
		for _, site := range zone.Sites {
			store.Bindings = append(store.Bindings, modstate.Binding{Zone: zone.Zone, Host: site.Host})
		}
	}
	return store
}

const moduleUsage = `usage: yingshield module {status|list|import FILE [--policy FILE]|revoke-import FILE|activate ID@VERSION|rollback|remove ID} [-config PATH]
       yingshield module sign-policy --input JSON --key FILE --leaf CERT --intermediate CERT --output FILE [--passphrase-file FILE]
       yingshield module pack --input MANIFEST --payload DIR --key FILE --leaf CERT --intermediate CERT --output FILE [--passphrase-file FILE]
       yingshield module sign-revocation --input JSON --key FILE --output FILE [--passphrase-file FILE]`

func moduleCLIError(code modtrust.Code, detail string) error {
	return &modtrust.Error{Code: code, Detail: detail}
}

func openModuleInput(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, moduleCLIError(modtrust.ContentMismatch, "module input is not a regular file")
	}
	return file, nil
}

func runModuleCommand(args []string, output io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(output, moduleUsage)
		return nil
	}
	command := args[0]
	if command == "sign-policy" || command == "sign-revocation" || command == "pack" {
		return runModuleSigning(command, args[1:], output, moduleTrustVerifier, modtrust.Clock{Now: time.Now()})
	}
	flags := flag.NewFlagSet("module "+command, flag.ContinueOnError)
	flags.SetOutput(output)
	flags.Usage = func() { fmt.Fprintln(output, moduleUsage) }
	path := flags.String("config", defaultConfigPath, "path to JSON config file")
	var policyPath *string
	if command == "import" {
		policyPath = flags.String("policy", "", "signed policy envelope file")
	}
	var options, operands []string
	remaining := args[1:]
	for len(remaining) > 0 {
		arg := remaining[0]
		remaining = remaining[1:]
		if arg == "--" {
			operands = append(operands, remaining...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			options = append(options, arg)
			name := strings.TrimLeft(arg, "-")
			if (name == "config" || (command == "import" && name == "policy")) && len(remaining) > 0 {
				options = append(options, remaining[0])
				remaining = remaining[1:]
			}
			continue
		}
		operands = append(operands, arg)
	}
	if err := flags.Parse(options); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return moduleCLIError(modtrust.Incompatible, moduleUsage)
	}
	want := 0
	switch command {
	case "status", "list", "rollback":
	case "import", "revoke-import", "activate", "remove":
		want = 1
	default:
		return moduleCLIError(modtrust.Incompatible, moduleUsage)
	}
	if len(operands) != want {
		return moduleCLIError(modtrust.Incompatible, moduleUsage)
	}
	explicit := false
	flags.Visit(func(option *flag.Flag) { explicit = explicit || option.Name == "config" })
	cfg, err := loadConfig(*path, explicit)
	if err != nil {
		return fmt.Errorf("%w: %v", modtrust.Incompatible, err)
	}
	store := signedModuleStore(cfg, resolveStateDir(cfg, *path))
	switch command {
	case "status", "list":
		loaded, err := store.Load()
		status := loaded.Status
		if status.Trust == modtrust.Unwired {
			fmt.Fprintln(output, "unwired: module trust anchor not injected; external modules are disabled")
			return nil
		}
		fmt.Fprintf(output, "trust: %s; root SPKI SHA-256: %s; policy sequence: %d; revocation epoch: %d; active: %d; staged: %d\n", status.Trust, status.RootSPKI, status.PolicySequence, status.RevocationEpoch, len(status.Active), len(status.Staged))
		if store.Dir == "" {
			fmt.Fprintln(output, "disabled: external modules require a persistent state_dir")
			return nil
		}
		if status.Recovered {
			fmt.Fprintln(output, "degraded: restored previous known-good set for this runtime")
		}
		if command == "list" {
			for _, release := range status.Staged {
				state := "staged"
				for _, active := range status.Active {
					if active == release {
						state = "active"
						break
					}
				}
				if status.RevokedReleases[release.Exact()] {
					state = "revoked"
				}
				fmt.Fprintf(output, "%s  %s  sequence=%d  sha256=%s\n", release.Exact(), state, release.Sequence, release.Manifest)
			}
		}
		return err
	case "revoke-import":
		file, err := openModuleInput(operands[0])
		if err != nil {
			return moduleCLIError(modtrust.ContentMismatch, "cannot open revocation bundle")
		}
		defer file.Close()
		if err := store.ImportRevocation(file); err != nil {
			return err
		}
		fmt.Fprintln(output, "root-signed revocations committed; affected modules disabled")
		return nil
	case "import":
		if store.Verifier.Status() == modtrust.Unwired {
			return moduleCLIError(modtrust.SignerUntrusted, "module trust anchor is unwired")
		}
		pack, err := openModuleInput(operands[0])
		if err != nil {
			return moduleCLIError(modtrust.ContentMismatch, "cannot open module package")
		}
		defer pack.Close()
		var policy io.Reader
		if *policyPath != "" {
			file, err := openModuleInput(*policyPath)
			if err != nil {
				return moduleCLIError(modtrust.ContentMismatch, "cannot open signed policy file")
			}
			defer file.Close()
			policy = file
		}
		release, err := store.Import(pack, policy)
		if err == nil {
			fmt.Fprintf(output, "staged %s (sequence %d, sha256=%s)\n", release.Exact(), release.Sequence, release.Manifest)
		}
		return err
	case "activate":
		err := store.Activate(operands[0])
		if err == nil {
			fmt.Fprintf(output, "activated %s\n", operands[0])
		}
		return err
	case "rollback":
		err := store.Rollback()
		if err == nil {
			fmt.Fprintln(output, "restored previous known-good set")
		}
		return err
	default:
		err := store.Remove(operands[0])
		if err == nil {
			fmt.Fprintf(output, "removed %s\n", operands[0])
		}
		return err
	}
}
