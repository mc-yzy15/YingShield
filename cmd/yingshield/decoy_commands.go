package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const decoyUsage = `usage: yingshield decoy canary status [-config PATH]
       yingshield decoy canary rotate [-config PATH] -host HOST -template ID
       yingshield decoy canary revoke [-config PATH] -batch ID
       yingshield decoy receiver status [-config PATH]`

func runDecoyCommand(args []string, output io.Writer) error {
	if len(args) > 0 && args[0] == "receiver" && (len(args) == 1 || strings.HasPrefix(args[1], "-")) {
		args = append([]string{"receiver", "status"}, args[1:]...)
	}
	if len(args) < 2 || args[0] == "-h" || args[0] == "--help" || args[1] == "-h" || args[1] == "--help" {
		_, err := fmt.Fprintln(output, decoyUsage)
		return err
	}
	command := args[0] + " " + args[1]
	flags := flag.NewFlagSet("decoy "+command, flag.ContinueOnError)
	flags.SetOutput(output)
	configPath := flags.String("config", defaultConfigPath, "path to JSON config file")
	var host, template, batch string
	switch command {
	case "canary rotate":
		flags.StringVar(&host, "host", "", "hostname of the active Canary template")
		flags.StringVar(&template, "template", "", "active Canary template ID")
	case "canary revoke":
		flags.StringVar(&batch, "batch", "", "batch identifier from canary status")
	case "canary status", "receiver status":
	default:
		return errors.New(decoyUsage)
	}
	if err := flags.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || (command == "canary rotate" && (host == "" || template == "")) ||
		(command == "canary revoke" && batch == "") {
		return errors.New(decoyUsage)
	}
	explicit := false
	flags.Visit(func(option *flag.Flag) { explicit = explicit || option.Name == "config" })
	cfg, err := loadConfig(*configPath, explicit)
	if err != nil {
		return err
	}
	dir := resolveStateDir(cfg, *configPath)
	encoder := json.NewEncoder(output)
	if command == "canary rotate" || command == "canary revoke" {
		return changeCanaryBatch(cfg, dir, command, host, template, batch, encoder)
	}
	now := time.Now()
	var canaries *decoy.Canaries
	if dir != "" && (command != "receiver status" || cfg.DecoyReceiver().Enabled) {
		canaries, err = decoy.OpenCanaries(dir, false)
		if err != nil {
			return err
		}
	}
	if command == "receiver status" {
		return encoder.Encode(decoyReceiverStatus(cfg.DecoyReceiver(), canaries))
	}
	status := struct {
		Initialized bool                `json:"initialized"`
		Batches     []decoy.BatchStatus `json:"batches"`
	}{Initialized: canaries != nil, Batches: []decoy.BatchStatus{}}
	if canaries != nil {
		status.Batches = canaries.Status(now)
	}
	return encoder.Encode(status)
}

func changeCanaryBatch(cfg *config.Config, dir, command, host, template, batch string, encoder *json.Encoder) error {
	if dir == "" {
		return errors.New("Canary batch changes require a persistent state_dir")
	}
	var scope decoy.Scope
	if command == "canary rotate" {
		var found bool
		scope, found = configuredCanaryScope(cfg, host, template)
		if !found {
			return errors.New("no active Canary template matches the requested host and template")
		}
	}
	lock, err := statefile.Lock(dir)
	if err != nil {
		return fmt.Errorf("stop YingShield before changing Canary batches: %w", err)
	}
	defer lock.Close()
	if command == "canary revoke" {
		existing, err := decoy.OpenCanaries(dir, false)
		if err != nil {
			return err
		}
		if existing == nil {
			return errors.New("no Canary state to revoke")
		}
	}
	canaries, err := decoy.OpenCanaries(dir, true)
	if err != nil {
		return err
	}
	var result decoy.BatchStatus
	if command == "canary rotate" {
		result, err = canaries.Rotate(scope, time.Now())
	} else {
		result, err = canaries.Revoke(batch, time.Now())
	}
	if err != nil {
		return err
	}
	return encoder.Encode(result)
}

func configuredCanaryScope(cfg *config.Config, host, template string) (decoy.Scope, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, zone := range cfg.Zones {
		for _, site := range zone.Sites {
			if site.Host != host || site.Decoy == nil || site.Decoy.Mode != decoy.Active {
				continue
			}
			for _, entry := range site.Decoy.Entries {
				if entry.Kind == decoy.CanaryKind && entry.TemplateID == template {
					return decoy.Scope{Zone: zone.Zone, Host: host, Template: template}, true
				}
			}
		}
	}
	return decoy.Scope{}, false
}

type receiverStatus struct {
	Enabled              bool   `json:"enabled"`
	Initialized          bool   `json:"initialized"`
	URL                  string `json:"url,omitempty"`
	Exposure             string `json:"exposure,omitempty"`
	ExternalReachability string `json:"external_reachability"`
}

func decoyReceiverStatus(cfg decoy.ReceiverConfig, canaries *decoy.Canaries) receiverStatus {
	status := receiverStatus{Enabled: cfg.Enabled, ExternalReachability: "not_observed"}
	if cfg.Enabled {
		status.Initialized = canaries != nil
		status.Exposure = cfg.Exposure
		if status.Exposure == "" {
			status.Exposure = "private"
		}
		if status.Exposure == "public" {
			status.ExternalReachability = "unverified"
		}
		if path := canaries.ReceiverPath(cfg.Path); path != "" {
			status.URL = cfg.URL(path)
		}
	}
	return status
}
