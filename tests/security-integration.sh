#!/usr/bin/env bash
# Run from a disposable Kimai 2.71.0 installation with OidcBundle copied into var/plugins.
set -euo pipefail

plugin=var/plugins/OidcBundle
[[ -f "$plugin/OidcBundle.php" && ! -e "$plugin/.disabled" ]]
export APP_ENV=prod APP_DEBUG=0
work=$(mktemp -d)
cleanup() {
    rm -f "$plugin/.disabled"
    rm -rf "$work"
    php bin/console cache:clear --no-warmup >/dev/null
}
trap cleanup EXIT

touch "$plugin/.disabled"
php bin/console cache:clear --no-warmup >/dev/null
php bin/console debug:config security --format=json --no-ansi >"$work/baseline.json"
php bin/console debug:firewall secured_area --no-ansi >"$work/baseline-firewall"

rm "$plugin/.disabled"
php bin/console cache:clear --no-warmup >/dev/null
php bin/console debug:config security --format=json --no-ansi >"$work/plugin.json"
php bin/console debug:firewall secured_area --no-ansi >"$work/plugin-firewall"
php bin/console debug:firewall api --no-ansi >"$work/api-firewall"

php "$(dirname "$0")/verify-security.php" "$work"
