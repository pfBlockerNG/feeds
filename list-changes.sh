#!/bin/sh
# Writes the hosts that feeds.json changed since the commit or tag $1 to the job's summary, each one also as a warning.
set -eu
old=$(mktemp)
trap 'rm -f "$old"' EXIT
if ! git cat-file -e "$1:feeds.json" 2>/dev/null; then
	echo "No feeds.json in $1 to compare with." >>"$GITHUB_STEP_SUMMARY"
	exit 0
fi
git show "$1:feeds.json" >"$old"
changes=$(go run . changes "$old" feeds.json)
{
	echo "### Changed hosts since $1"
	echo '```'
	echo "${changes:-none}"
	echo '```'
} >>"$GITHUB_STEP_SUMMARY"
[ -z "$changes" ] || printf '%s\n' "$changes" | sed 's/^/::warning::/'
