package decoy

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

const MaxResponseBytes = 4 << 10

//go:embed templates/ai-tools-v1.json
var aiToolsV1 string

type Template struct {
	body string
}

func NewTemplate(body string) (Template, error) {
	if len(body) == 0 || len(body) > MaxResponseBytes {
		return Template{}, errors.New("decoy template body out of bounds")
	}
	return Template{body: body}, nil
}

func Builtin(id string) (Template, bool) {
	if id != "ai-tools-v1" {
		return Template{}, false
	}
	template, err := NewTemplate(aiToolsV1)
	return template, err == nil
}

func RouteTemplate(route Entry) (Template, error) {
	if route.TemplateBody != "" {
		body := strings.TrimSpace(route.TemplateBody)
		if !validTemplateID(route.TemplateID) || len(body) > MaxResponseBytes || !strings.HasPrefix(body, "{") || !json.Valid([]byte(body)) {
			return Template{}, errors.New("decoy requires a labeled static JSON object template")
		}
		return NewTemplate(body)
	}
	if template, ok := Builtin(route.TemplateID); ok {
		return template, nil
	}
	return Template{}, errors.New("unknown decoy template_id")
}

func validTemplateID(value string) bool {
	return len(value) > 0 && len(value) <= 64 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
}

func (template Template) ContentLength() string { return strconv.Itoa(len(template.body)) }

func (template Template) WithCanary(token, receiver string) (Template, error) {
	if len(token) != canaryLength || len(receiver) > maxReceiverURL {
		return Template{}, errors.New("decoy Canary fields out of bounds")
	}
	base := strings.TrimSpace(template.body)
	if !strings.HasSuffix(base, "}") {
		return Template{}, errors.New("decoy Canary requires a JSON object template")
	}
	fields, err := json.Marshal(struct {
		APIKey   string `json:"api_key"`
		Endpoint string `json:"endpoint"`
	}{APIKey: token, Endpoint: receiver})
	if err != nil {
		return Template{}, err
	}
	base = strings.TrimSpace(strings.TrimSuffix(base, "}"))
	if base != "{" {
		base += ","
	}
	return NewTemplate(base + "\n  \"canary\": " + string(fields) + "\n}\n")
}

const maxReceiverURL = 8 + 253 + 6 + 256

func (template Template) WriteTo(writer io.Writer) (int64, error) {
	count, err := io.WriteString(writer, template.body)
	return int64(count), err
}
