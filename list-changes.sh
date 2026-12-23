#!/bin/sh
# Writes the hosts that feeds.json changed since the commit or tag $1 to the job's summary, each one also as a warning.
set -eu
since=$(git rev-parse --verify --end-of-options "${1:?}^{commit}")
old=$(mktemp)
trap 'rm -f "$old"' EXIT
if [ -z "$(git ls-tree "$since" feeds.json)" ]; then
	echo '{}' >"$old" # the change that adds the catalog: every feed is new
else
	git show "$since:feeds.json" >"$old"
fi
changes=$(go run . changes "$old" feeds.json)
{
	echo "### Changed hosts since $1"
	echo '```'
	echo "${changes:-none}"
	echo '```'
} >>"$GITHUB_STEP_SUMMARY"
[ -z "$changes" ] || printf '%s\n' "$changes" | sed 's/^/::warning::/'
