package main

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"
)

//go:embed page.html
var pageHTML string

// updates are the values of a group's cron, in the words of pfBlockerNG's Update Frequency setting.
var updates = map[string]string{"01hour": "Every hour", "08hours": "Every 8 hours", "12hours": "Every 12 hours",
	"EveryDay": "Once a day", "Weekly": "Weekly"}

// row is a feed, or an alternate, which has no name and state of its own but those of the feed before it.
type row struct {
	Feed
	Alternate, Discontinued bool
}

// Rows are the group's feeds, each followed by its alternates.
func (g Group) Rows() (rows []row) {
	for _, feed := range g.Feeds {
		gone := feed.Status == "discontinued"
		rows = append(rows, row{feed, false, gone})
		for _, alt := range feed.Alternate {
			alt.Name, alt.Website = feed.Name, feed.Website
			rows = append(rows, row{alt, true, gone})
		}
	}
	return rows
}

// writePage writes the page that shows a release to people. It has the English texts.
func writePage(w io.Writer, bundle *Bundle, catalog *Catalog, now time.Time) error {
	page, err := template.New("page").Funcs(template.FuncMap{
		"text": func(key string) string { return bundle.Texts["en"][key] },
		"updates": func(cron string) string {
			if words, ok := updates[cron]; ok {
				return words
			}
			return cron
		},
		"complete": func(address string) bool { return !strings.Contains(address, "{") },
	}).Parse(pageHTML)
	if err != nil {
		return err
	}
	type kind struct {
		ID, Title string
		Groups    map[string]Group
	}
	groups, feeds := len(catalog.IPv4)+len(catalog.IPv6)+len(catalog.DNSBL), 0
	catalog.each(func(string, string, Feed, bool) { feeds++ })
	return page.Execute(w, map[string]any{
		"Version": bundle.Version, "Now": now.UTC(), "GroupCount": groups, "FeedCount": feeds,
		"Kinds":       []kind{{"ipv4", "IPv4", catalog.IPv4}, {"ipv6", "IPv6", catalog.IPv6}, {"dnsbl", "DNSBL", catalog.DNSBL}},
		"Credentials": catalog.Credentials,
	})
}
