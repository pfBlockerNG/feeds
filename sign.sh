#!/bin/sh
# sign.sh PUBLIC BUNDLE OUT - writes to OUT the base64 Ed25519 signature of BUNDLE, a newline, and BUNDLE. The private key
# is in FEEDS_SIGNING_KEY. The public key must accept the signature: one that Core does not know would reach nobody.
set -eu
work=$(mktemp -d) # only its owner can enter it
trap 'rm -rf "$work"' EXIT
printf '%s\n' "${FEEDS_SIGNING_KEY:?}" >"$work/key"
openssl pkeyutl -sign -rawin -inkey "$work/key" -in "$2" -out "$work/signature"
openssl pkeyutl -verify -rawin -pubin -inkey "$1" -sigfile "$work/signature" -in "$2"
{
	base64 <"$work/signature" | tr -d '\n'
	echo
	cat "$2"
} >"$work/signed"
cat "$work/signed" >"$3"
