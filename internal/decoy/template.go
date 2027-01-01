package decoy

import (
	_ "embed"
	"errors"
	"io"
	"strconv"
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

func (template Template) ContentLength() string { return strconv.Itoa(len(template.body)) }

func (template Template) WriteTo(writer io.Writer) (int64, error) {
	count, err := io.WriteString(writer, template.body)
	return int64(count), err
}
