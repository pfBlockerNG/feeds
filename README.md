# pfBlockerNG feeds

The catalog of feeds that [pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG) offers, the list scripts that some of them need, and the labels of the credentials that some of them ask for. Each release delivers all of it as one signed bundle, <https://feeds.pfblockerng.com/feeds.bundle>, so that a moved feed can be corrected without a new version of pfBlockerNG.

pfBlockerNG does not download these bundles yet. [pfBlockerNG#5692](https://github.com/pfBlockerNG/pfBlockerNG/issues/5692) tracks that work, and until its second part is done, change the copies in the pfBlockerNG repository too.

This repository holds addresses, scripts and labels, never the content of a feed.

| Path | Content |
|---|---|
| `feeds.json` | The catalog. Its keys are described in [feeds-catalog.md](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/feeds-catalog.md). |
| `scripts/` | The Starlark list scripts. Those that a feed or an administrator can choose are named `<type>_pfB_<Name>.star`, any other is a library for them. A name of another form that starts with `ip_`, `dnsbl_` or `hook_` is left to administrators. |
| `i18n/<locale>.json` | The labels of the credential sets, by the key that `feeds.json` names. Each needs an English text in `en.json`. Another language, such as `pt_BR.json`, may lack some. |
| `*.go` | The tool that checks and builds a bundle, and its tests. It uses only Go's standard library. |
| `sign.sh` | Signs a bundle with `openssl`. |
| `scripttest/` | The tests of the scripts. They run in pfBlockerNG's own script runner, at the commit that its `go.mod` names. |
| `signing-key.pub.pem` | The public key that pfBlockerNG checks a bundle with. |

## Change a feed or a script

1. Edit `feeds.json` or `scripts/`. When a feed moves, put its former address in `past_urls`.
2. For a new credential set or field, add its label to `i18n/en.json`.
3. Run `go test ./...`, and `go -C scripttest test ./...` for a script.
4. Open a pull request. Its check lists every new or renamed feed, every feed whose host changed, and every host that newly receives a user's credentials. Look at each of them before you approve.

## Release

1. Run the **Release** workflow on `main`.
2. Read the summary of its `prepare` job: the changes since the last release and the changed hosts.
3. Approve the `signing` environment. The workflow then builds and signs the bundle, publishes it with GitHub Pages and tags the commit with the version.

If a job fails, choose "Re-run failed jobs", not "Re-run all jobs". If it is the `tag` job, do so before any other release: the next one would not know of this one.

The version is `v<YYYY-MM-DD>.<N>.<commit>`: the UTC date, the day's number from 1, and the start of the commit. A higher date, then a higher number, is newer.

## Bundle file

`feeds.bundle` is one line with the base64 Ed25519 signature of everything after that line, and then a JSON object:

| Key | Content |
|---|---|
| `format` | A number that goes up when a bundle needs something that older versions of pfBlockerNG do not have. They refuse a number above the one they know. |
| `version` | The version of the release |
| `catalog` | `feeds.json` |
| `scripts` | The text of each script, by file name |
| `texts` | The labels, by locale and then by key |

## Signing key

The private key is the secret `FEEDS_SIGNING_KEY` of the `signing` environment and is used for nothing else. If it leaks or is lost, create a new pair, replace the secret and `signing-key.pub.pem`, and release a pfBlockerNG version with the new public key. Until a firewall has that version, it refuses the new bundles and keeps the last one it accepted. Until then, it also accepts a bundle signed with the old key.

## License

Apache-2.0, except the scripts that name another license in their header: the AWS scripts are GPL-2.0-only.
