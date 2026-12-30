package endpoint

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"

	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const maxInventoryStateBytes = 192 << 20
const maxImportStateBytes = 32 << 20

type savedParam struct {
	Param Param `json:"param"`
	Seen  int64 `json:"seen"`
}

type savedEndpoint struct {
	Endpoint Endpoint     `json:"endpoint"`
	Params   []savedParam `json:"params,omitempty"`
}

type savedCandidate struct {
	Candidate      Candidate    `json:"candidate"`
	Sources        []string     `json:"sources,omitempty"`
	SuccessSources []string     `json:"success_sources,omitempty"`
	KnownStatus    int64        `json:"known_status"`
	Params         []savedParam `json:"params,omitempty"`
	ContentTypes   []string     `json:"content_types,omitempty"`
}

type learnedState struct {
	Version    int              `json:"version"`
	Endpoints  []savedEndpoint  `json:"endpoints"`
	Candidates []savedCandidate `json:"candidates"`
	Promoted   int64            `json:"promoted"`
	Evicted    int64            `json:"evicted"`
}

func NewPersistentRegistry(cfg Config, dir string) *Registry {
	r := NewRegistry(cfg)
	r.stateDir = dir
	var imports []Endpoint
	if readState(filepath.Join(dir, "openapi-endpoints.json"), maxImportStateBytes, &imports) {
		for _, ep := range imports {
			if normalized, err := normalizeEndpoint(ep); err == nil && normalized.Source == SourceOpenAPI {
				if r.addLocked(normalized) != nil {
					break
				}
			}
		}
	}
	var saved learnedState
	if readState(filepath.Join(dir, "learned-endpoints.json"), maxInventoryStateBytes, &saved) && saved.Version == 1 {
		r.restoreLearned(saved)
	}
	return r
}

func readState(path string, limit int64, output any) bool {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err == nil {
		defer file.Close()
		info, statErr := file.Stat()
		switch {
		case statErr != nil:
			err = statErr
		case !info.Mode().IsRegular() || info.Size() > limit:
			err = fmt.Errorf("invalid snapshot size or type")
		default:
			decoder := json.NewDecoder(io.LimitReader(file, limit+1))
			err = decoder.Decode(output)
			if err == nil && decoder.Decode(new(json.RawMessage)) != io.EOF {
				err = fmt.Errorf("trailing snapshot data")
			}
		}
	}
	if err != nil {
		slog.Warn("ignoring unreadable endpoint state", "path", path, "error", err)
	}
	return err == nil
}

func writeState(path string, limit int, state any) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(data) > limit {
		return fmt.Errorf("endpoint: inventory snapshot exceeds %d bytes", limit)
	}
	return statefile.Replace(path, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
}

func (r *Registry) saveImportsLocked(incoming []Endpoint) error {
	imports := make(map[string]Endpoint)
	for key, entry := range r.endpoints {
		if entry.ep.Source == SourceOpenAPI {
			imports[key] = entry.ep
		}
	}
	for _, ep := range incoming {
		imports[keyOf(ep.Method, ep.Path)] = ep
	}
	ordered := make([]Endpoint, 0, len(imports))
	for _, ep := range imports {
		ordered = append(ordered, ep)
	}
	sort.Slice(ordered, func(left, right int) bool {
		return keyOf(ordered[left].Method, ordered[left].Path) < keyOf(ordered[right].Method, ordered[right].Path)
	})
	return writeState(filepath.Join(r.stateDir, "openapi-endpoints.json"), maxImportStateBytes, ordered)
}

func saveParams(stats map[string]*paramStat) []savedParam {
	var params []savedParam
	for _, stat := range stats {
		params = append(params, savedParam{Param: stat.param, Seen: stat.seen})
	}
	return params
}

func restoreParams(params []savedParam, count int64) map[string]*paramStat {
	stats := make(map[string]*paramStat)
	for _, saved := range params[:min(len(params), maxParamsPerLearn)] {
		if saved.Seen > 0 && saved.Seen <= count && learnableParamName(saved.Param.Name) {
			mergeParamStats(stats, []Param{saved.Param})
			if stat := stats[string(saved.Param.In)+"\x00"+saved.Param.Name]; stat != nil {
				stat.seen = saved.Seen
			}
		}
	}
	return stats
}

func mapKeys[V any](entries map[string]V) []string {
	var keys []string
	for key := range entries {
		keys = append(keys, key)
	}
	return keys
}

func (r *Registry) Flush() error {
	if r.stateDir == "" {
		return nil
	}
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return nil
	}
	saved := learnedState{Version: 1, Promoted: r.promoted, Evicted: r.evicted}
	for elem := r.learnedLRU.Front(); elem != nil; elem = elem.Next() {
		entry := elem.Value.(*entry)
		ep := entry.ep
		ep.Schema.ContentTypes = append([]string(nil), ep.Schema.ContentTypes...)
		saved.Endpoints = append(saved.Endpoints, savedEndpoint{Endpoint: ep, Params: saveParams(entry.paramStats)})
	}
	for elem := r.candLRU.Front(); elem != nil; elem = elem.Next() {
		candidate := elem.Value.(*candidate)
		saved.Candidates = append(saved.Candidates, savedCandidate{Candidate: candidate.cand,
			Sources: mapKeys(candidate.sources), SuccessSources: mapKeys(candidate.successSources),
			KnownStatus: candidate.knownStatus, Params: saveParams(candidate.paramStats), ContentTypes: mapKeys(candidate.ctypes)})
	}
	r.dirty = false
	r.mu.Unlock()
	if err := writeState(filepath.Join(r.stateDir, "learned-endpoints.json"), maxInventoryStateBytes, saved); err != nil {
		r.mu.Lock()
		r.dirty = true
		r.mu.Unlock()
		return err
	}
	return nil
}

func (r *Registry) restoreLearned(saved learnedState) {
	r.promoted, r.evicted = max(0, saved.Promoted), max(0, saved.Evicted)
	for _, item := range saved.Endpoints {
		ep, err := normalizeEndpoint(item.Endpoint)
		if err != nil || ep.Source != SourceLearned || item.Endpoint.Observations <= 0 {
			continue
		}
		key := keyOf(ep.Method, ep.Path)
		if r.endpoints[key] != nil || len(r.endpoints) >= r.cfg.MaxEndpoints {
			continue
		}
		ep.Observations, ep.FirstSeen, ep.LastSeen = item.Endpoint.Observations, item.Endpoint.FirstSeen, item.Endpoint.LastSeen
		if r.addLocked(ep) == nil {
			r.endpoints[key].paramStats = restoreParams(item.Params, ep.Observations)
		}
	}
	for _, item := range saved.Candidates {
		if len(r.candidates) >= r.cfg.MaxCandidates {
			break
		}
		row := item.Candidate
		template, err := normalizeTemplate(row.Path)
		if err != nil || template != row.Path || !validMethodToken(row.Method) || row.Count <= 0 ||
			row.SuccessCount < 0 || row.SuccessCount > item.KnownStatus || item.KnownStatus > row.Count || row.LastSeen.Before(row.FirstSeen) {
			continue
		}
		key := keyOf(row.Method, row.Path)
		if r.endpoints[key] != nil || r.candidates[key] != nil {
			continue
		}
		candidate := &candidate{cand: row, knownStatus: item.KnownStatus}
		candidate.sources = make(map[string]struct{})
		candidate.successSources = make(map[string]struct{})
		for _, source := range item.Sources[:min(len(item.Sources), maxTrackedSources)] {
			if len(source) <= 64 {
				candidate.sources[source] = struct{}{}
			}
		}
		for _, source := range item.SuccessSources[:min(len(item.SuccessSources), maxTrackedSources)] {
			if len(source) <= 64 {
				candidate.successSources[source] = struct{}{}
			}
		}
		candidate.cand.Sources, candidate.cand.SuccessSources = len(candidate.sources), len(candidate.successSources)
		candidate.paramStats = restoreParams(item.Params, row.Count)
		candidate.ctypes = make(map[string]bool)
		for _, contentType := range item.ContentTypes[:min(4, len(item.ContentTypes))] {
			candidate.ctypes[truncate(contentType, 128)] = true
		}
		candidate.lruElem = r.candLRU.PushBack(candidate)
		r.candidates[key] = candidate
	}
}
