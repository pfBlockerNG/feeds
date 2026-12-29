#!/bin/sh
# Writes the addresses that feeds.json changed since the commit or tag $1 to the job's summary, each one also as a warning.
# Fails if a feed ID, a legacy ID, a category ID or a script that a list can use is gone since then.
set -eu
since=$(git rev-parse --verify --end-of-options "${1:?}^{commit}")
gone=$(git diff --name-only --no-renames --diff-filter=D "$since" -- 'scripts/ip_*' 'scripts/dnsbl_*')
if [ -n "$gone" ]; then
	echo "A list can use these scripts, so they must stay:" "$gone" >&2
	exit 1
fi
if [ -n "$(git ls-tree "$since" categories.json)" ]; then # not there before the change that adds it
	categories=$(git show "$since:categories.json")
	for id in $(printf '%s\n' "$categories" | grep -o '"cat\.[^"]*"'); do
		grep -qF "$id" categories.json || gone="$gone $id"
	done
fi
if [ -n "$gone" ]; then
	echo "A category keeps its ID, so these must stay:$gone" >&2
	exit 1
fi
old=$(mktemp)
trap 'rm -f "$old"' EXIT
if [ -z "$(git ls-tree "$since" feeds.json)" ]; then
	echo '{}' >"$old" # the change that adds the catalog: every feed is new
else
	git show "$since:feeds.json" >"$old"
fi
changes=$(go run . changes "$old" feeds.json)
{
	echo "### Changed addresses since $1"
	echo '```'
	echo "${changes:-none}"
	echo '```'
} >>"$GITHUB_STEP_SUMMARY"
[ -z "$changes" ] || printf '%s\n' "$changes" | sed 's/%/%25/g; s/^/::warning::/'
