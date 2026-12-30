package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

const journalLimit = 32 << 20

type journalRecord struct {
	Event    Event  `json:"event"`
	Recorded uint64 `json:"recorded"`
	Dropped  uint64 `json:"dropped"`
}

type journal struct {
	path      string
	limit     int64
	size      int64
	lastError time.Time
}

func NewPersistentStore(dir string, capacity int) *MemoryStore {
	return newPersistentStore(dir, capacity, journalLimit)
}

func newPersistentStore(dir string, capacity int, limit int64) *MemoryStore {
	store := NewMemoryStore(capacity)
	active := &journal{path: filepath.Join(dir, "events.jsonl"), limit: limit}
	var recorded, dropped uint64
	for _, path := range []string{active.path + ".1", active.path} {
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			active.warn(err)
			continue
		}
		if path == active.path {
			if info, err := file.Stat(); err == nil {
				active.size = info.Size()
			}
		}
		reader := bufio.NewReaderSize(io.LimitReader(file, limit+1), 16<<10)
		for {
			line, err := reader.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) {
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = reader.ReadSlice('\n')
				}
				if err != nil {
					break
				}
				continue
			}
			if len(line) > 1 {
				var record journalRecord
				if json.Unmarshal(line, &record) == nil && record.Recorded > recorded && record.Dropped <= record.Recorded && !record.Event.Time.IsZero() {
					store.Add(record.Event)
					recorded, dropped = record.Recorded, record.Dropped
				}
			}
			if err != nil {
				break
			}
		}
		file.Close()
	}
	store.recorded, store.dropped = recorded, max(dropped, recorded-uint64(store.count))
	store.journal = active
	return store
}

func (j *journal) warn(err error) {
	if time.Since(j.lastError) >= time.Minute {
		slog.Error("event journal unavailable", "path", j.path, "error", err)
		j.lastError = time.Now()
	}
}

func (j *journal) append(record journalRecord) {
	data, err := json.Marshal(record)
	if err != nil {
		j.warn(err)
		return
	}
	data = append(append([]byte{'\n'}, data...), '\n')
	if j.size+int64(len(data)) > j.limit && j.size > 0 {
		if err := os.Rename(j.path, j.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
			j.warn(err)
			return
		}
		j.size = 0
	}
	file, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		j.warn(err)
		return
	}
	written, err := file.Write(data)
	j.size += int64(written)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		j.warn(err)
	}
}
