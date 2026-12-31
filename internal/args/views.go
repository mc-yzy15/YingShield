package args

import "strings"

// BySource returns the arguments extracted from one source, in
// extraction order.
func (r Result) BySource(src Source) []Arg {
	var out []Arg
	for _, a := range r.Args {
		if a.Source == src {
			out = append(out, a)
		}
	}
	return out
}

// ParameterArgs returns the non-cookie arguments (query and body
// sources) in extraction order. Cookies are a separate namespace;
// a consumer that scans request parameters must not see them as
// parameters.
func (r Result) ParameterArgs() []Arg {
	var out []Arg
	for _, a := range r.Args {
		if a.Source != SourceCookie {
			out = append(out, a)
		}
	}
	return out
}

// ParameterValues returns the values of the non-cookie arguments in
// extraction order. It is the projection shape analysis consumes:
// values only, no names.
func (r Result) ParameterValues() []string {
	var out []string
	for _, a := range r.Args {
		if a.Source != SourceCookie {
			out = append(out, a.Value)
		}
	}
	return out
}

// ParamNameMap groups non-cookie argument values by lower-cased name,
// preserving extraction order. It is the projection behaviour and
// credential detection consume for field lookups.
func (r Result) ParamNameMap() map[string][]string {
	out := make(map[string][]string)
	for _, a := range r.Args {
		if a.Source == SourceCookie {
			continue
		}
		name := strings.ToLower(a.Name)
		out[name] = append(out[name], a.Value)
	}
	return out
}

// BodyArgs returns every body-source argument (form, JSON,
// multipart, XML) in extraction order.
func (r Result) BodyArgs() []Arg {
	var out []Arg
	for _, a := range r.Args {
		switch a.Source {
		case SourceForm, SourceJSON, SourceMultipart, SourceXML:
			out = append(out, a)
		}
	}
	return out
}
