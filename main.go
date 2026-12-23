// Command feeds checks, builds and signs the bundle that pfBlockerNG's Core downloads.
//
//	feeds build COMMIT [TAG...]          write the unsigned bundle of this checkout to stdout
//	feeds sign PUBLIC BUNDLE             sign BUNDLE with the private key on stdin, and write the signed file to stdout
//	feeds changes BEFORE AFTER           list the hosts that changed between two feeds.json files, for a reviewer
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
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	switch {
	case len(args) >= 2 && args[0] == "build":
		catalog, scripts, err := Load(".")
		if err != nil {
			return err
		}
		version, err := NextVersion(time.Now(), args[1], args[2:])
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(Bundle{Format, version, catalog, scripts})
	case len(args) == 3 && args[0] == "sign":
		public, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		payload, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		private, err := io.ReadAll(stdin)
		if err != nil {
			return err
		}
		file, err := Sign(payload, private, public)
		if err != nil {
			return err
		}
		_, err = stdout.Write(file)
		return err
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
	return errors.New("usage: feeds build COMMIT [TAG...] | sign PUBLIC BUNDLE | changes BEFORE AFTER")
}
