package webguard

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// The state file is saved every few minutes and only when something
// changed, so the CLI would show a running tripwire hours behind. The
// running guard writes its live status here instead, often.
const (
	snapshotFile  = "webguard-status.json"
	snapshotEvery = 15 * time.Second
	// snapshotFresh: four missed writes and the agent is taken as stopped.
	snapshotFresh = 4 * snapshotEvery
)

type snapshot struct {
	WrittenAt time.Time `json:"written_at"`
	Status    Status    `json:"status"`
}

func snapshotPath(dataDir string) string { return filepath.Join(dataDir, snapshotFile) }

func (g *Guard) writeSnapshot() {
	b, err := json.Marshal(snapshot{WrittenAt: time.Now(), Status: g.Status()})
	if err != nil {
		return
	}
	if err := writeAtomic(g.cfg.DataDir, snapshotFile, b); err != nil {
		log.Printf("webguard: writing the status snapshot: %v", err)
	}
}

func writeAtomic(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// LoadLiveStatus returns the running guard's latest snapshot when it is
// fresh (live true), else what the state file last saved.
func LoadLiveStatus(dataDir string) (st Status, live bool, err error) {
	if b, rerr := os.ReadFile(snapshotPath(dataDir)); rerr == nil {
		var sn snapshot
		if json.Unmarshal(b, &sn) == nil && time.Since(sn.WrittenAt) < snapshotFresh {
			return sn.Status, true, nil
		}
	} else if !errors.Is(rerr, fs.ErrNotExist) {
		log.Printf("webguard: status snapshot unreadable: %v", rerr)
	}
	st, err = LoadStatus(dataDir)
	return st, false, err
}
