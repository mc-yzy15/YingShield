package challenge

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const replayLimit = 12 << 20

type replayJournal struct {
	path           string
	size           int64
	uncertainUntil time.Time
	lastError      time.Time
}

func NewPersistent(secret []byte, difficulty int, dir string) *Challenger {
	challenger := New(secret, difficulty)
	journal := &replayJournal{path: filepath.Join(dir, "challenge-spent.log")}
	challenger.replay = journal
	challenger.spent = make(map[[32]byte]time.Time)
	file, err := os.Open(journal.path)
	if errors.Is(err, os.ErrNotExist) {
		return challenger
	}
	now := time.Now()
	if err == nil {
		defer file.Close()
		var info os.FileInfo
		info, err = file.Stat()
		if err == nil {
			journal.size = info.Size()
			if journal.size > replayLimit || !info.Mode().IsRegular() {
				err = fmt.Errorf("invalid spent log size or type")
			} else {
				err = readSpent(file, challenger.spent, now)
			}
		}
	}
	if err != nil {
		journal.uncertainUntil = now.Add(MaxChallengeTTL)
		journal.warn(err)
	}
	return challenger
}

func readSpent(reader io.Reader, spent map[[32]byte]time.Time, now time.Time) error {
	scanner := bufio.NewScanner(io.LimitReader(reader, replayLimit))
	scanner.Buffer(make([]byte, 256), 256)
	var invalid bool
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		digest, timestamp, _ := strings.Cut(line, " ")
		var key [32]byte
		count, hashErr := hex.Decode(key[:], []byte(digest[:min(len(digest), 64)]))
		seconds, timeErr := strconv.ParseInt(timestamp, 10, 64)
		if len(digest) != 64 || count != len(key) || hashErr != nil || timeErr != nil || len(spent) >= maxSpentEntries {
			invalid = true
			continue
		}
		expires := time.Unix(seconds, 0)
		if expires.After(now.Add(MaxChallengeTTL)) {
			invalid = true
		} else if expires.After(now) {
			spent[key] = expires
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("invalid spent log records")
	}
	return nil
}

func (j *replayJournal) warn(err error) {
	if time.Since(j.lastError) >= time.Minute {
		slog.Error("challenge replay journal: redemption blocked", "path", j.path, "error", err)
		j.lastError = time.Now()
	}
}

func (j *replayJournal) append(key [32]byte, expires time.Time, spent map[[32]byte]time.Time, now time.Time) bool {
	line := fmt.Sprintf("\n%x %d\n", key, expires.Unix())
	if j.size+int64(len(line)) > replayLimit || !j.uncertainUntil.IsZero() {
		var size int64
		err := statefile.Replace(j.path, func(writer io.Writer) error {
			buffer := bufio.NewWriter(writer)
			for hash, expiry := range spent {
				if expiry.After(now) {
					count, err := fmt.Fprintf(buffer, "%x %d\n", hash, expiry.Unix())
					if err != nil {
						return err
					}
					size += int64(count)
				}
			}
			return buffer.Flush()
		})
		if err != nil {
			j.warn(err)
			return false
		}
		j.size = size
		j.uncertainUntil = time.Time{}
	}
	file, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		var count int
		count, err = file.WriteString(line)
		if err == nil {
			err = file.Sync()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err == nil && j.size == 0 {
			err = statefile.SyncDir(filepath.Dir(j.path))
		}
		if err == nil {
			j.size += int64(count)
		}
	}
	if err != nil {
		j.warn(err)
	}
	return err == nil
}
