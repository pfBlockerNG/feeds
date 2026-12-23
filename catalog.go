package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Catalog is the part of feeds.json that the checks read.
type Catalog struct {
	Credentials map[string]CredentialSet `json:"credentials"`
	IPv4        map[string]Group         `json:"ipv4"`
	IPv6        map[string]Group         `json:"ipv6"`
	DNSBL       map[string]Group         `json:"dnsbl"`
}

type CredentialSet struct {
	Label    json.RawMessage  `json:"label"`
	Register string           `json:"register"`
	Fields   map[string]Field `json:"fields"`
}

type Field struct {
	Label  json.RawMessage `json:"label"`
	Secret *bool           `json:"secret"`
	Was    []string        `json:"was"`
}

type Group struct {
	Feeds []Feed `json:"feeds"`
}

type Feed struct {
	Header     string            `json:"header"`
	URL        string            `json:"url"`
	Website    string            `json:"website"`
	Register   string            `json:"register"`
	Status     string            `json:"status"`
	Script     string            `json:"script"`
	Credential string            `json:"credential"`
	Basic      []string          `json:"basic"`
	Headers    map[string]string `json:"headers"`
	Alternate  []Feed            `json:"alternate"`
}

var (
	name        = regexp.MustCompile(`^\w+$`)
	setID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	placeholder = regexp.MustCompile(`\{(\w+)\}`)
	fixedHost   = regexp.MustCompile(`^https://[^/{}@]+/`)
	scriptName  = regexp.MustCompile(`^((ip|dnsbl)_(pre|post)_pfB_\w+|\w+)\.star$`)
)

// sections are the catalog's three kinds of groups, with the start of the name of a script that their feeds may use.
func (c *Catalog) sections() []section {
	return []section{{"ipv4", "ip_pre_pfB_", c.IPv4}, {"ipv6", "ip_pre_pfB_", c.IPv6}, {"dnsbl", "dnsbl_pre_pfB_", c.DNSBL}}
}

type section struct {
	name, scripts string
	groups        map[string]Group
}

// each calls f for every feed and alternate, in a fixed order; where names it.
func (c *Catalog) each(f func(where string, group string, scripts string, feed Feed, offered bool)) {
	for _, s := range c.sections() {
		for _, g := range slices.Sorted(maps.Keys(s.groups)) {
			for _, feed := range s.groups[g].Feeds {
				group := s.name + "/" + g
				offered := feed.Status != "discontinued" // the Feeds page does not offer such a feed
				f(group+"/"+feed.Header, group, s.scripts, feed, offered)
				for _, alt := range feed.Alternate {
					f(group+"/"+alt.Header, group, s.scripts, alt, offered)
				}
			}
		}
	}
}

// Faults says why the catalog and the scripts cannot be released; none when they can.
func Faults(c *Catalog, scripts map[string]string) []string {
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }

	for file := range scripts {
		if !scriptName.MatchString(file) {
			fault("scripts/%s: not a script name", file)
		}
	}
	for _, s := range c.sections() {
		if len(s.groups) == 0 {
			fault("%s: no group", s.name)
		}
		for g, group := range s.groups {
			if !name.MatchString(g) || len(group.Feeds) == 0 {
				fault("%s/%s: not a group name, or a group without a feed", s.name, g)
			}
		}
	}
	for id, set := range c.Credentials {
		faults = append(faults, credentialFaults(id, set)...)
	}

	headers, groupScripts := map[string]bool{}, map[string]string{}
	c.each(func(where, group, prefix string, feed Feed, offered bool) {
		if !name.MatchString(feed.Header) {
			fault("%s: %q is not a header", where, feed.Header)
		}
		if key := strings.ToLower(where); headers[key] {
			fault("%s: the group has this header twice", where)
		} else {
			headers[key] = true
		}
		if u, err := url.Parse(feed.URL); err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			fault("%s: %q is not a web address", where, feed.URL)
		}
		for _, link := range []string{feed.Website, feed.Register} {
			if link != "" && !webOrMail(link) {
				fault("%s: %q is not a link", where, link)
			}
		}
		if feed.Script != "" {
			if _, ok := scripts[feed.Script]; !ok || !strings.HasPrefix(feed.Script, prefix) {
				fault("%s: %s is not a script for this feed", where, feed.Script)
			}
			if other := groupScripts[group]; other != "" && other != feed.Script {
				fault("%s: a group has one script, its feeds name %s and %s", where, other, feed.Script)
			}
			groupScripts[group] = feed.Script
		}
		if offered {
			faults = append(faults, useFaults(where, feed, c.Credentials)...)
		}
	})
	slices.Sort(faults) // the maps above have no order
	return faults
}

func webOrMail(link string) bool {
	return strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "mailto:")
}

// credentialFaults checks one provider's credential set. The texts belong to the GUIs, so a label is only a key.
func credentialFaults(id string, set CredentialSet) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, id+": "+fmt.Sprintf(format, args...)) }
	label := func(value json.RawMessage, key string) {
		var text map[string]string
		if json.Unmarshal(value, &text) != nil || len(text) != 1 || text["i18n"] != key {
			fault(`the label must be {"i18n": %q}`, key)
		}
	}
	if !setID.MatchString(id) {
		fault("not a set ID")
	}
	label(set.Label, "credentials."+id+".label")
	if strings.HasPrefix(set.Register, "http://") || !webOrMail(set.Register) {
		fault("has no https:// or mailto: registration page")
	}
	if len(set.Fields) == 0 {
		fault("no field")
	}
	seen := map[string]bool{}
	for field, spec := range set.Fields {
		label(spec.Label, "credentials."+id+"."+field+".label")
		for _, f := range append([]string{field}, spec.Was...) {
			if !name.MatchString(f) {
				fault("%q is not a field ID", f)
			}
			if seen[f] {
				fault("the field ID %s is used twice", f)
			}
			seen[f] = true
		}
		switch {
		case spec.Secret == nil:
			fault("%s does not say whether it is secret", field)
		case !*spec.Secret && field != "username":
			fault("%s is no secret, so the Credentials page would show its value", field)
		}
	}
	return faults
}

// useFaults checks how a feed uses its credential set.
func useFaults(where string, feed Feed, sets map[string]CredentialSet) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, where+": "+fmt.Sprintf(format, args...)) }
	used := map[string]bool{}
	for _, text := range append(slices.Collect(maps.Values(feed.Headers)), feed.URL) {
		for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
			used[m[1]] = true
		}
	}
	for _, field := range feed.Basic {
		used[field] = true
	}
	if strings.Contains(feed.URL, "_API_KEY_") {
		fault("names its key by _API_KEY_ instead of a credential set")
	}
	if feed.Credential == "" {
		if len(used) > 0 {
			fault("uses %v without a credential set", slices.Sorted(maps.Keys(used)))
		}
		return faults
	}
	set, ok := sets[feed.Credential]
	if !ok {
		fault("the credential set %s is not in the catalog", feed.Credential)
		return faults
	}
	if len(used) == 0 {
		fault("uses no field of %s", feed.Credential)
	}
	for _, field := range slices.Sorted(maps.Keys(used)) {
		if _, ok := set.Fields[field]; !ok {
			fault("%s has no field %s", feed.Credential, field)
		}
	}
	if feed.Basic != nil && len(feed.Basic) != 2 {
		fault("basic must name a user and a password field")
	}
	if feed.Register != "" {
		fault("registers where its set does, not on a page of its own")
	}
	if !fixedHost.MatchString(feed.URL) {
		fault("sends credentials to %s, not over HTTPS to a fixed host", feed.URL)
	}
	return faults
}

// Changes lists what a reviewer must look at between two catalogs: a feed that now comes from another host, and a host
// that newly receives the values of a credential set.
func Changes(before, after *Catalog) []string {
	type at struct{ what, origin string }
	origins := func(c *Catalog) (feeds map[string]bool, all, keys map[at]bool) {
		feeds, all, keys = map[string]bool{}, map[at]bool{}, map[at]bool{}
		c.each(func(where, _, _ string, feed Feed, _ bool) {
			origin := feed.URL
			if u, err := url.Parse(feed.URL); err == nil {
				origin = strings.ToLower(u.Scheme + "://" + u.Host)
			}
			feeds[where] = true
			all[at{where, origin}] = true
			if feed.Credential != "" {
				keys[at{feed.Credential, origin}] = true
			}
		})
		return feeds, all, keys
	}
	known, old, oldKeys := origins(before)
	_, now, nowKeys := origins(after)
	var changes []string
	for a := range nowKeys {
		if !oldKeys[a] {
			changes = append(changes, fmt.Sprintf("CREDENTIALS: %q newly receives the values of the credential set %q", a.origin, a.what))
		}
	}
	for a := range now {
		if known[a.what] && !old[a] {
			changes = append(changes, fmt.Sprintf("HOST: the feed %q now comes from %q", a.what, a.origin))
		}
	}
	slices.Sort(changes)
	return changes
}
