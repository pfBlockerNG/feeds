# pfBlockerNG feeds

The catalog of feeds that [pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG) offers, the list scripts that some of them need, and the texts that describe them. Each release delivers all of it as one signed bundle, <https://feeds.pfblockerng.com/feeds.bundle>, so that a moved feed can be corrected without a new version of pfBlockerNG. <https://feeds.pfblockerng.com/> shows the catalog of the latest release.

The `devel` branch of pfBlockerNG looks for a new release once a day. By default it only tells the administrator, who then accepts the release on the Feeds page. An older version gets a new catalog only with a new version of pfBlockerNG, which [ships a release](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/feeds-catalog.md) of its own.

This repository holds addresses, scripts and texts, never the content of a feed.

| Path | Content |
|---|---|
| `feeds.json` | The catalog. Its keys are described in [feeds-catalog.md](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/feeds-catalog.md). |
| `categories.json` | The categories of feeds: what a feed blocks, such as `cat.ip.attackers` or `cat.dnsbl.ads`, or `cat.ip.allow` and `cat.dnsbl.allow` for lists to allow. |
| `scripts/` | The Starlark list scripts. Those that a feed or an administrator can choose are named `<type>_pfB_<Name>.star`, any other is a library for them. A name of another form that starts with `ip_`, `dnsbl_` or `hook_` is left to administrators. |
| `i18n/<locale>.json` | The texts that `feeds.json` and `categories.json` name by a key: the labels of the credential sets, the descriptions of the groups, the notes of the feeds, and the names and descriptions of the categories. Each needs an English text in `en.json`, and one in French and Portuguese if a page shows it (see [Translations](#translations)). |
| `*.go` | The tool that checks and builds a bundle and its web page, and its tests. It uses only Go's standard library. |
| `page.html`, `catalog.js`, `site/` | The template of the web page, the script that searches, sorts and filters its feeds, and its logo, icons and fonts. `catalog.js` is a copy of `src/usr/local/www/pfblockerng/pfblockerng_feeds_catalog.js` of [pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG): change it there first. The style and `site/assets/` are copies of those of [pfBlockerNG/pkg](https://github.com/pfBlockerNG/pkg). To see the page of a checkout, run `go run . page test >site/index.html` and open that file. Its links to a release and to scripts work only for the version of a release. |
| `sign.sh` | Signs a bundle with `openssl`. |
| `scripttest/` | The tests of the scripts. They run in pfBlockerNG's own script runner, at the commit that its `go.mod` names. |
| `signing-key.pub.pem` | The public key that pfBlockerNG checks a bundle with. |

## Change a feed or a script

1. Edit `feeds.json` or `scripts/`. When a feed moves, put its former address in `past_urls`.
   - **Mirrors:** if the provider serves the same list at other addresses too, or agrees to a copy elsewhere, a feed or an alternate can name them in `mirrors`. When `url` fails, pfBlockerNG tries them in this order. Compare their files with that of `url` first: each must be the same list in the same format. The check takes only HTTPS addresses without a login, each once, and no mirrors for a feed with credentials. An address can be in `past_urls` and in `mirrors`.
   - **Adblock format for DNSBL feeds:** when the provider offers the same list in Adblock syntax (`||name^`), use that file. It is richer: it can hold exceptions, and its rules cover the subdomains of a name, which plain names and `hosts` lines do only with **Wildcard Blocking**. Before you change the format of a feed, compare both files: the Adblock one must have the same names. Keep the other file if the Adblock one is an older or a smaller list, or if it needs rules that pfBlockerNG skips, such as those for browsers only (`$third-party`, `##`) or, until [pfBlockerNG#6796](https://github.com/pfBlockerNG/pfBlockerNG/issues/6796) is done, names with an asterisk. Feeds in use follow the new address at their next download.
2. Give a new feed its `categories`: every kind that its provider or the list itself says it blocks, such as `["cat.dnsbl.ads", "cat.dnsbl.tracking"]`. An alternate names none: it has those of its feed. An IPv4 and an IPv6 list of the same source have the same ones. A list to allow has `cat.ip.allow` or `cat.dnsbl.allow`, and only such a list may stand in a group with the action `permit`. An IP one must: pfBlockerNG starts a new group for it as Disabled. For a DNSBL one, look at its lines, because pfBlockerNG adds it with the action of its group: plain names or `hosts` lines need `permit`, as Deny blocks them. Adblock exceptions (`@@||name^`) need `block`, as pfBlockerNG ignores Adblock rules in a feed with the action Permit.
3. Give each feed and each alternate a name (`feed`) of its own, because the pages show nothing else to tell them apart. The check refuses a feed without a name, and a name that another one of the same section (`ipv4`, `ipv6` or `dnsbl`) has, also when only capitals or spaces differ. Write the name of a provider the same way in all its feeds, as the provider writes it. An IPv4 and an IPv6 list of the same source have the same name.
   - **Another version or another source of a feed:** the main one keeps the plain name, and the others say in parentheses what is different: `EasyList` and `EasyList (Firebog)`, or `PhishTank` and `PhishTank (With Application Key)`. When none is the main one, each says it.
   - **Different feeds of one provider:** a hyphen between spaces, and then what the list is: `Emerging Threats - Tor Nodes` and `Emerging Threats - Compromised IPs`. A list whose own name starts with that of its provider keeps it as it is: `EasyList German`.
   - **Both:** the hyphen comes first: `Bambenek Consulting - C2 IPs (All Families)`.
4. For a new category, credential set or field, a description or a note, name its key in `feeds.json` or `categories.json` and add its text to every file of `i18n/`. The description of a group mostly needs only English (see [Translations](#translations)).
5. Run `go test ./...`, and `go -C scripttest test ./...` for a script. The test of the web page needs Chrome, in the `PATH` or named by `$CHROME`, and is skipped without it.
6. Open a pull request. Its check lists every feed that is newly offered, every feed whose address changed, every mirror that is new, gone or in another place, and every host that newly receives a user's credentials. Look at each of them before you approve.

### Experimental feeds

A feed without a proven track record, such as one of a new project, can be in the catalog as experimental. Look at its content first.

```json
"status": "experimental",
"info": [{"i18n": "feeds.shared.experimental"}]
```

The check asks for both. Each alternate of the feed needs them too, or is discontinued with a note of its own: pfBlockerNG's Feeds page does not take the status of an alternate from its feed.

A feed is experimental for 3 to 6 months. By the end of that time, decide whether to take both away, or to discontinue the feed. Its `id` stays, so lists that use it go on working when the label is gone. An experimental feed is never a recommended one, so the check refuses it in `ipv4/PRI1` and `dnsbl/ADs_Basic`: pfBlockerNG's setup wizard adds the feeds of these groups without a look at this status.

### Facts about a feed

They tell a user what to expect of a feed before they choose it. Leave out a fact that you do not know, and never guess one. An alternate has the facts of its feed and names none, except for `included_in`. Two IP lists, or two DNSBL lists, with the same address have the same categories and facts, again except for `included_in`.

| Key | Value |
| --- | --- |
| `method` | How the list is made: `honeypot`, `curated` (by hand), `automatic` (from reports or measurements, without a review of each entry), or `compiled` (from other lists). |
| `first_published` | When the list first appeared, as exactly as it is known: `2010-05-14`, `2010-05`, `2010`, `ca. 2010`, or `< 2010` for a list that is older than that. `<` also takes a month or a day. |
| `first_published_url` | The page that shows it. Always needed with `first_published`. |
| `update_frequency` | How often the provider says that the list is updated, as a duration of ISO 8601 with one number and one unit: minutes (`PT5M`), hours (`PT1H`), days (`P1D`), weeks (`P1W`) or months (`P1M`). Or `irregular`. |
| `license` | The [SPDX ID](https://spdx.org/licenses/), such as `MIT`, or several with ` OR ` between them, such as `GPL-3.0-or-later OR CC-BY-SA-3.0+`; `custom` for terms of the provider's own; or `unknown` if you looked and found none. The check knows the IDs in `licenses` in `facts.go`. |
| `license_url` | The page with the license or the terms. Always needed with `custom`. |
| `commercial_use` | `yes`, `no`, or `unknown` if the terms do not say, or contradict each other or those of the lists that it is made of. |
| `languages` | For a list made for some languages only: their codes of ISO 639, such as `["nb", "da"]`. The check knows those in `languages` in `facts.go`. |
| `included_in` | The IDs of the feeds or alternates of the same section that contain this very list. An alternate has its own, as it is another cut of the list. |

### What must stay

A list of a firewall can name a feed or a script of this repository, so the check refuses a change that removes one that is already on `main`. Existing lists follow an ID to its new address, so look at each changed address.

- **Feed IDs:** every feed and alternate has an `id` that no other one has: a random UUID of version 4, such as `uuidgen -r` prints. It never changes, also when the feed gets another name, header, address or group of the same section (`ipv4`, `ipv6` or `dnsbl`). Never give it to another feed: the check cannot tell that from a feed that moves. A dead feed stays in the catalog with `"status": "discontinued"`. pfBlockerNG offers an alternate whatever its status, so a dead one also needs a warning note.
- **Legacy IDs:** `legacy_id` is, for nearly every feed, the header in lower case that it had before the UUIDs. The lists of pfBlockerNG 3.x and of the 4.0 betas up to b10 hold no ID, so an upgrade looks a feed up by it. It never changes, also when the feed is renamed. A new feed has none, which the check cannot tell.
- **Headers:** a feed's `header` names its file on the firewall, so no other feed or alternate of the same section (`ipv4`, `ipv6` or `dnsbl`) has it.
- **Category IDs:** the `id` of a category never changes and is never given to another one. A category is never removed, also when no feed has it. Its name and the feeds that have it can change.
- **Scripts:** a script that a feed or an administrator can choose is never removed or renamed.

### Texts

```json
"info": [
	{"i18n": "feeds.shared.from_urls", "warning": true},
	{"i18n": "feeds.shared.abuse_ch_terms"}
]
```

`info` is a list of notes of a feed, each shown on a line of its own. A group has none: no page shows a group, only its feeds. pfBlockerNG's setup wizard stores the description of `ipv4/PRI1` and of `dnsbl/ADs_Basic` with the groups that it makes. A text has no layout: no line break, no HTML and no `-LB-`. A text that several feeds use has a key under `feeds.shared.`. Lists of one provider each have a note of a few words that tells them apart, such as `Only Tor exit nodes`. An alternate with notes of its own does not show those of its feed, so repeat a warning that applies to both.

`"warning": true` marks a note to see before choosing the feed: false positives, blocking that breaks something, a very large list, a paid subscription, or a feed that no longer works.

### Translations

pfBlockerNG shows the texts in the language of its user, from `i18n/en.json`, `i18n/fr.json` or `i18n/pt_BR.json`. A text that a language lacks appears in English.

The French and Portuguese texts are automatic translations that no native speaker has read, except where somebody has replaced one.

To add a translation by hand:

1. Open the file of the language, such as `i18n/pt_BR.json`.
2. Below the first line, the `{`, add a line with the key, your text and a comma: `"feeds.shared.the_key": "Your text.",`. The order of the lines does not matter.

To replace an automatic translation, change the text on its line. No tool writes these files, so nothing overwrites yours. When an English text changes, change its translations too.

A text without its translations stops nothing. A pull request that adds one gets the yellow label `translations missing`, and the summary of its check `translations` names the file, the key and the English text of each. The first ten also appear as warnings. The label goes away when the translations are there. The summary of a release lists every text that still lacks one, as `go run . untranslated` does. A pull request from a fork gets the warnings, but no label.

The description of a group needs only English, except for the two that the setup wizard stores. pfBlockerNG's [glossary](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/interface-glossary.md) explains the terms. Names of feeds and providers are not translated.

## Release

1. Run the **Release** workflow on `main`.
2. Read the summary of its `prepare` job: the changes since the last release, the changed addresses, and the texts without a translation.
3. Approve the `signing` environment. The workflow then builds and signs the bundle, publishes it with GitHub Pages, together with the page that shows it, and creates a GitHub release with the version as its tag.

If a job fails, choose "Re-run failed jobs", not "Re-run all jobs". If it is the `tag` job, do so before any other release: the next one would not know of this one.

The version is `v<YYYY-MM-DD>.<N>.<commit>`: the UTC date, the day's number from 1, and the start of the commit. A higher date, then a higher number, is newer.

## Bundle file

`feeds.bundle` is one line with the base64 Ed25519 signature of everything after that line, and then a JSON object:

| Key | Content |
|---|---|
| `format` | A number that goes up when a bundle needs something that older versions of pfBlockerNG do not have. They refuse a number above the one they know. |
| `version` | The version of the release |
| `catalog` | `feeds.json` |
| `categories` | `categories.json`. It is not in the catalog, because the Feeds page of a pfBlockerNG without categories fails on an object there that it does not know. |
| `scripts` | The text of each script, by file name |
| `texts` | The texts, by locale and then by key |

## Signing key

The private key is the secret `FEEDS_SIGNING_KEY` of the `signing` environment and is used for nothing else. If it leaks or is lost, create a new pair, replace the secret and `signing-key.pub.pem`, and release a pfBlockerNG version with the new public key. Until a firewall has that version, it refuses the new bundles and keeps the last one it accepted. Until then, it also accepts a bundle signed with the old key.

## License

Apache-2.0, except the scripts that name another license in their header: the AWS scripts are GPL-2.0-only. The fonts in `site/assets/fonts/` are under the SIL Open Font License, whose texts are beside them. The logo and icons are pfBlockerNG's brand.
