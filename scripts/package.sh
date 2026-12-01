#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
version=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["extra"]["kimai"]["version"])' "$root/OidcBundle/composer.json")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
output=${1:-"$root/dist"}
mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$root/OidcBundle" "$work/"
cp "$root/LICENSE" "$work/OidcBundle/LICENSE"
rm -f "$work/OidcBundle/.disabled"
(
    cd "$work"
    zip -qr "OidcBundle-$version.zip" OidcBundle
)
mv "$work/OidcBundle-$version.zip" "$output/"
printf '%s\n' "$output/OidcBundle-$version.zip"
