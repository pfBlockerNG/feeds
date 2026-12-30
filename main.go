// Command feeds checks and builds the bundle that pfBlockerNG's Core downloads, and the web page that shows it.
//
//	feeds version COMMIT [TAG...]    print the version of a release of COMMIT, after the versions in the tags
//	feeds build VERSION              write the unsigned bundle of this checkout to stdout
//	feeds page VERSION               write the web page that shows this checkout to stdout
//	feeds untranslated [BASE]        list the shown texts of this checkout that a language lacks, with the English text of each; with
//	                                 the directory of an earlier checkout, each line says whether the text was missing there already
//	feeds changes BEFORE AFTER       list the changed addresses between two feeds.json files, for a reviewer; a lost feed ID or legacy ID is an error
package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	switch {
	case len(args) >= 2 && args[0] == "version":
		version, err := NextVersion(time.Now(), args[1], args[2:])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, version)
		return err
	case len(args) == 2 && args[0] == "build":
		bundle, err := Load(".")
		if err != nil {
			return err
		}
		bundle.Version = args[1]
		return json.NewEncoder(stdout).Encode(bundle)
	case (len(args) == 1 || len(args) == 2) && args[0] == "untranslated":
		bundle, err := Load(".")
		if err != nil {
			return err
		}
		catalog, err := parseCatalog(bundle.Catalog)
		if err != nil {
			return err
		}
		missing := Untranslated(catalog, bundle.Texts)
		var before map[string]string
		if len(args) == 2 {
			if before, err = untranslatedBefore(args[1]); err != nil {
				return err
			}
		}
		var lines []string
		for gap, english := range missing {
			line := gap + ", in English: " + english
			if _, old := before[gap]; old {
				line = "Missing before: " + line
			} else if len(args) == 2 {
				line = "Added: " + line
			}
			lines = append(lines, line+"\n")
		}
		slices.Sort(lines) // what the pull request adds comes first
		_, err = io.WriteString(stdout, strings.Join(lines, ""))
		return err
	case len(args) == 2 && args[0] == "page":
		bundle, err := Load(".")
		if err != nil {
			return err
		}
		catalog, err := parseCatalog(bundle.Catalog)
		if err != nil {
			return err
		}
		bundle.Version = args[1]
		return writePage(stdout, bundle, catalog, time.Now())
	case len(args) == 3 && args[0] == "changes":
		before, err := readCatalog(args[1])
		if err != nil {
			return err
		}
		after, err := readCatalog(args[2])
		if err != nil {
			return err
		}
		for _, change := range Changes(before, after) {
			fmt.Fprintln(stdout, change)
		}
		if lost := Lost(before, after); len(lost) > 0 {
			return fmt.Errorf("a feed keeps its ID and its legacy ID, and stays in the catalog as discontinued: %s", strings.Join(lost, "; "))
		}
		return nil
	}
	return errors.New("usage: feeds version COMMIT [TAG...] | build VERSION | page VERSION | untranslated [BASE] | changes BEFORE AFTER")
}

// untranslatedBefore reads an earlier checkout, which can break a rule that is newer than it.
func untranslatedBefore(dir string) (map[string]string, error) {
	catalog, err := readCatalog(filepath.Join(dir, "feeds.json"))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	texts, err := readTexts(root)
	if err != nil {
		return nil, err
	}
	return Untranslated(catalog, texts), nil
}

func readCatalog(path string) (*Catalog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalog // not strict: a former catalog can have keys that are gone since, and the check reads the new one strictly
	if err := jsonv2.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}
