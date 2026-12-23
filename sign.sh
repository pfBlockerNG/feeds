#!/bin/sh
# sign.sh PUBLIC BUNDLE OUT - writes to OUT the base64 Ed25519 signature of BUNDLE, a newline, and BUNDLE. The private key
# is in FEEDS_SIGNING_KEY and its password in FEEDS_SIGNING_PASSWORD. The public key must accept the signature: one that Core does not know would reach nobody.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "${FEEDS_SIGNING_KEY:?}" >"$work/key"
: "${FEEDS_SIGNING_PASSWORD:?}"
if ! grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----' "$work/key"; then
	echo 'the private key has no password' >&2
	exit 1
fi
openssl pkeyutl -sign -rawin -passin env:FEEDS_SIGNING_PASSWORD -inkey "$work/key" -in "$2" -out "$work/signature"
openssl pkeyutl -verify -rawin -pubin -inkey "$1" -sigfile "$work/signature" -in "$2"
{
	base64 <"$work/signature" | tr -d '\n'
	echo
	cat "$2"
} >"$work/signed"
cat "$work/signed" >"$3"
