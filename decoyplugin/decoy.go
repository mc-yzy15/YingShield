package decoyplugin

import (
	"encoding/json"
	"errors"
	"html/template"
)

var ErrCommercialRequired = errors.New("Smith 定版 (2027-01-02): decoy tuning requires the Commercial Edition and its decoy plugin")

type SiteFields struct {
	EntryList json.RawMessage `json:"entries,omitempty"`
}

type ReceiverFields struct {
	Path          json.RawMessage `json:"path,omitempty"`
	Port          json.RawMessage `json:"port,omitempty"`
	Exposure      json.RawMessage `json:"exposure,omitempty"`
	TLSTerminated json.RawMessage `json:"tls_terminated,omitempty"`
}

func (fields ReceiverFields) Present() bool {
	return len(fields.Path)+len(fields.Port)+len(fields.Exposure)+len(fields.TLSTerminated) != 0
}

func (fields ReceiverFields) Overlay(update ReceiverFields) ReceiverFields {
	if update.Path != nil {
		fields.Path = update.Path
	}
	if update.Port != nil {
		fields.Port = update.Port
	}
	if update.Exposure != nil {
		fields.Exposure = update.Exposure
	}
	if update.TLSTerminated != nil {
		fields.TLSTerminated = update.TLSTerminated
	}
	return fields
}

type SiteInput struct {
	Zone, Host, Mode, Preset string
	Confirmed                bool
	SiteFields
}

type ReceiverInput struct {
	Host, Listen, TLSListen string
	Enabled, Confirmed      bool
	ReceiverFields
}

const CanaryKind = "canary"

type Route struct {
	Path, TemplateID, Kind string
	TemplateBody           string
}

type ReceiverPlan struct {
	Path            string
	Endpoint        func(path string) string
	AcceptTransport func(ReceiverTransport) bool
}

type ReceiverTransport struct {
	TLS    bool
	PeerIP string
}

type DecoyTuningProvider interface {
	ResolveSite(SiteInput) ([]Route, error)
	ResolveReceiver(ReceiverInput) (ReceiverPlan, error)
}

type PanelInput struct {
	SiteInput
	Receiver ReceiverInput
}

type PanelControls struct {
	Site, Receiver template.HTML
}

type PanelProvider interface {
	DecoyControls(PanelInput) PanelControls
}

type PanelScriptProvider interface {
	DecoyPanelScript() string
}
