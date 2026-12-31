package zone

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/net/idna"
)

const maxPSLBytes = 4 << 20

type PSL struct {
	exact, wildcard, exception map[string]bool
}

func LoadPSL(path string) (*PSL, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parsePSL(file)
}

func parsePSL(reader io.Reader) (*PSL, error) {
	psl := &PSL{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	limited := &io.LimitedReader{R: reader, N: maxPSLBytes + 1}
	scanner := bufio.NewScanner(limited)
	for line := 1; scanner.Scan(); line++ {
		rule := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if rule == "" || strings.HasPrefix(rule, "//") {
			continue
		}
		kind := psl.exact
		if strings.HasPrefix(rule, "*.") {
			kind, rule = psl.wildcard, rule[2:]
		} else if strings.HasPrefix(rule, "!") {
			kind, rule = psl.exception, rule[1:]
			if !strings.Contains(rule, ".") {
				return nil, fmt.Errorf("invalid PSL exception on line %d", line)
			}
		}
		ascii, err := idna.Lookup.ToASCII(rule)
		if err != nil || ParseHostStrict(ascii) != ascii || ascii == "" || net.ParseIP(ascii) != nil {
			return nil, fmt.Errorf("invalid PSL rule on line %d", line)
		}
		kind[ascii] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limited.N == 0 || len(psl.exact)+len(psl.wildcard) == 0 {
		return nil, fmt.Errorf("PSL data is empty or exceeds %d bytes", maxPSLBytes)
	}
	return psl, nil
}

func (psl *PSL) RegistrableDomain(host string) string {
	if psl == nil {
		return RegistrableDomain(host)
	}
	host = NormalizeHost(host)
	if !strings.Contains(host, ".") || net.ParseIP(host) != nil || strings.HasSuffix(host, ".localhost") {
		if psl.exact[host] {
			return ""
		}
		return RegistrableDomain(host)
	}
	labels := strings.Split(host, ".")
	if allNumeric(labels) {
		return ""
	}
	suffixLabels := 1
	for index := range labels {
		suffix := strings.Join(labels[index:], ".")
		count := len(labels) - index
		if psl.exception[suffix] {
			return suffix
		}
		if psl.exact[suffix] {
			suffixLabels = max(suffixLabels, count)
		}
		if index > 0 && psl.wildcard[suffix] {
			suffixLabels = max(suffixLabels, count+1)
		}
	}
	if suffixLabels == len(labels) {
		return ""
	}
	return strings.Join(labels[len(labels)-suffixLabels-1:], ".")
}
