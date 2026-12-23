// Command feeds checks and builds the bundle that pfBlockerNG's Core downloads.
//
//	feeds version COMMIT [TAG...]    print the version of a release of COMMIT, after the versions in the tags
//	feeds build VERSION              write the unsigned bundle of this checkout to stdout
//	feeds changes BEFORE AFTER       list the changed hosts between two feeds.json files, for a reviewer
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
		catalog, scripts, err := Load(".")
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(Bundle{Format, args[1], catalog, scripts})
	case len(args) == 3 && args[0] == "changes":
		var catalogs [2]*Catalog
		for i, path := range args[1:] {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if catalogs[i], err = parseCatalog(raw); err != nil {
				return err
			}
		}
		for _, change := range Changes(catalogs[0], catalogs[1]) {
			fmt.Fprintln(stdout, change)
		}
		return nil
	}
	return errors.New("usage: feeds version COMMIT [TAG...] | build VERSION | changes BEFORE AFTER")
}
