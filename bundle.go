package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Format is the number that Core compares with the highest one it knows, and refuses a bundle above it. Raise it when a
// bundle needs something that older Cores do not have, such as a new key of the catalog that changes how a feed is read.
const Format = 1

// Bundle is what a release delivers. Its file is the base64 Ed25519 signature of the JSON, a newline, and the JSON.
type Bundle struct {
	Format  int               `json:"format"`
	Version string            `json:"version"`
	Catalog json.RawMessage   `json:"catalog"`
	Scripts map[string]string `json:"scripts"`
}

// Load reads the catalog and the scripts of a checkout, and refuses them when they have a fault.
func Load(dir string) (json.RawMessage, map[string]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "feeds.json"))
	if err != nil {
		return nil, nil, err
	}
	catalog, err := parseCatalog(raw)
	if err != nil {
		return nil, nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "scripts", "*"))
	if err != nil {
		return nil, nil, err
	}
	scripts := map[string]string{}
	for _, path := range paths {
		text, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		scripts[filepath.Base(path)] = string(text)
	}
	if faults := Faults(catalog, scripts); len(faults) > 0 {
		return nil, nil, errors.New(strings.Join(faults, "\n"))
	}
	return raw, scripts, nil
}

func parseCatalog(raw []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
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

// Sign returns the bundle file of payload, signed with the PEM private key, once the PEM public key accepts it: a release
// signed with a key that Core does not know would reach nobody.
func Sign(payload, private, public []byte) ([]byte, error) {
	key, err := parseKey[ed25519.PrivateKey](private, x509.ParsePKCS8PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("the private key: %w", err)
	}
	file := append([]byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))+"\n"), payload...)
	if _, err := Open(file, public); err != nil {
		return nil, err
	}
	return file, nil
}

// Open returns the payload of a bundle file whose signature the PEM public key accepts.
func Open(file, public []byte) ([]byte, error) {
	key, err := parseKey[ed25519.PublicKey](public, x509.ParsePKIXPublicKey)
	if err != nil {
		return nil, fmt.Errorf("the public key: %w", err)
	}
	line, payload, _ := bytes.Cut(file, []byte("\n"))
	signature, err := base64.StdEncoding.DecodeString(string(line))
	if err != nil || !ed25519.Verify(key, payload, signature) {
		return nil, errors.New("the public key does not accept the signature")
	}
	return payload, nil
}

func parseKey[K any](text []byte, parse func([]byte) (any, error)) (key K, err error) {
	block, _ := pem.Decode(text)
	if block == nil {
		return key, errors.New("no PEM block")
	}
	parsed, err := parse(block.Bytes)
	if err != nil {
		return key, err
	}
	key, ok := parsed.(K)
	if !ok {
		return key, errors.New("not an Ed25519 key")
	}
	return key, nil
}
