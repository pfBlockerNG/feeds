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
	Format     int                          `json:"format"`
	Version    string                       `json:"version"`
	Catalog    json.RawMessage              `json:"catalog"`
	Categories json.RawMessage              `json:"categories"`
	Scripts    map[string]string            `json:"scripts"`
	Texts      map[string]map[string]string `json:"texts"` // by locale, then by the key that the catalog or a category names
}

// Load reads the bundle of a checkout, which has no version yet, and refuses one with a fault.
func Load(dir string) (*Bundle, error) {
	root, err := os.OpenRoot(dir) // no link leads out of it, to a file of the machine that builds the bundle
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := root.ReadFile("feeds.json")
	if err != nil {
		return nil, err
	}
	catalog, err := parseCatalog(raw)
	if err != nil {
		return nil, err
	}
	list, err := root.ReadFile("categories.json")
	if err != nil {
		return nil, err
	}
	var categories Categories
	if err := jsonv2.Unmarshal(list, &categories, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("categories.json: %w", err)
	}
	scripts, err := readAll(root, "scripts")
	if err != nil {
		return nil, err
	}
	texts, err := readTexts(root)
	if err != nil {
		return nil, err
	}
	if faults := Faults(catalog, &categories, scripts, texts); len(faults) > 0 {
		return nil, errors.New(strings.Join(faults, "\n"))
	}
	return &Bundle{Format: Format, Catalog: raw, Categories: list, Scripts: scripts, Texts: texts}, nil
}

// readTexts reads the texts of each language.
func readTexts(root *os.Root) (map[string]map[string]string, error) {
	files, err := readAll(root, "i18n")
	if err != nil {
		return nil, err
	}
	texts := map[string]map[string]string{}
	for file, content := range files {
		locale, ok := strings.CutSuffix(file, ".json")
		var entries map[string]string
		if err := jsonv2.Unmarshal([]byte(content), &entries); err != nil {
			return nil, fmt.Errorf("i18n/%s: %w", file, err)
		}
		if !ok || entries == nil {
			return nil, fmt.Errorf("i18n/%s is not a <locale>.json with an object", file)
		}
		texts[locale] = entries
	}
	return texts, nil
}

// readAll reads the files of a directory, by name.
func readAll(root *os.Root, dir string) (map[string]string, error) {
	files, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return nil, err
	}
	contents := map[string]string{}
	for _, file := range files {
		content, err := root.ReadFile(dir + "/" + file.Name())
		if err != nil {
			return nil, err
		}
		contents[file.Name()] = string(content)
	}
	return contents, nil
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
