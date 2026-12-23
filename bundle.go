package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// Format is the number that Core compares with the highest one it knows, and refuses a bundle above it. Raise it when a
// bundle needs something that older Cores do not have, such as a new key of the catalog that changes how a feed is read.
const Format = 1

// Bundle is what a release delivers. sign.sh puts its signature before it.
type Bundle struct {
	Format  int               `json:"format"`
	Version string            `json:"version"`
	Catalog json.RawMessage   `json:"catalog"`
	Scripts map[string]string `json:"scripts"`
}

// Load reads the catalog and the scripts of a checkout, and refuses them when they have a fault.
func Load(dir string) (json.RawMessage, map[string]string, error) {
	root, err := os.OpenRoot(dir) // no link leads out of it, to a file of the machine that builds the bundle
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	raw, err := root.ReadFile("feeds.json")
	if err != nil {
		return nil, nil, err
	}
	catalog, err := parseCatalog(raw)
	if err != nil {
		return nil, nil, err
	}
	files, err := fs.ReadDir(root.FS(), "scripts")
	if err != nil {
		return nil, nil, err
	}
	scripts := map[string]string{}
	for _, file := range files {
		text, err := root.ReadFile("scripts/" + file.Name())
		if err != nil {
			return nil, nil, err
		}
		scripts[file.Name()] = string(text)
	}
	if faults := Faults(catalog, scripts); len(faults) > 0 {
		return nil, nil, errors.New(strings.Join(faults, "\n"))
	}
	return raw, scripts, nil
}

func parseCatalog(raw []byte) (*Catalog, error) {
	// Strict, unlike the older decoder: every GUI and Core must read the same catalog, so no key may appear twice, in another
	// case, or without a meaning.
	var c Catalog
	if err := jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("feeds.json: %w", err)
	}
	return &c, nil
}

// NextVersion is v<YYYY-MM-DD>.<N>.<commit>: the UTC date, the day's next number after those in tags, and the start of the
// commit.
func NextVersion(now time.Time, commit string, tags []string) (string, error) {
	if len(commit) != 40 || strings.Trim(commit, "0123456789abcdef") != "" {
		return "", fmt.Errorf("%q is not a full commit ID", commit)
	}
	day, last := "v"+now.UTC().Format(time.DateOnly)+".", 0
	for _, tag := range tags {
		if rest, ok := strings.CutPrefix(tag, day); ok {
			number, _, _ := strings.Cut(rest, ".")
			if n, err := strconv.Atoi(number); err == nil {
				last = max(last, n)
			}
		}
	}
	return fmt.Sprintf("%s%d.%s", day, last+1, commit[:7]), nil
}
