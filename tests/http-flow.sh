#!/usr/bin/env bash
# Exercise a configured disposable Kimai instance and its TLS fixture.
set -euo pipefail

app=$1
base=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl_local() { curl --noproxy '*' --max-time 10 -sS "$@"; }
location() { awk 'tolower($1)=="location:" {sub(/\r$/, "", $2); print $2; exit}' "$1"; }

curl_local -f "$base/en/login" >"$work/login"
grep -q 'name="_password"' "$work/login"
grep -q 'data-oidc-label="Company &lt;SSO&gt;"' "$work/login"
grep -q 'data-oidc-variant="primary"' "$work/login"
curl_local -f "$base/auth/oidc/login.js" >"$work/login.js"
grep -q 'link.textContent' "$work/login.js"
echo 'PASS: Custom login button is wired into the existing form page'

begin() {
    curl_local -f -D "$work/start" -o /dev/null -c "$work/cookies" "$base/auth/oidc/start"
    local authorize
    authorize=$(location "$work/start")
    [[ "$authorize" == https://oidc-provider:9443/authorize\?* ]]
    docker exec "$app" curl --noproxy '*' -fsS -D - -o /dev/null "$authorize" >"$work/provider"
    callback=$(location "$work/provider")
    [[ "$callback" == https://time.example.com/auth/oidc/callback\?* ]]
    callback="$base${callback#https://time.example.com}"
}

complete() {
    curl_local -f -D "$work/callback" -o /dev/null -b "$work/cookies" -c "$work/cookies" "$callback"
    target=$(location "$work/callback")
}

if [[ -n "${EXPECT_REJECTION:-}" ]]; then
    begin
    complete
    [[ "$target" == /auth/oidc/failed ]]
    curl_local -f -b "$work/cookies" "$base/en/login" >"$work/rejected-login"
    grep -q 'name="_password"' "$work/rejected-login"
    case "$EXPECT_REJECTION" in
        role) echo 'PASS: The role gate denies a local administrator whose signed group grants only ROLE_USER' ;;
        email-unverified) echo 'PASS: An unverified email cannot link a Kimai account' ;;
        email-disabled) echo 'PASS: A verified email cannot link a disabled Kimai account' ;;
        email-reserved) echo 'PASS: Email matching cannot take over an explicitly linked account' ;;
        link) echo 'PASS: An unlinked OIDC identity cannot establish a session' ;;
        *) exit 1 ;;
    esac
    exit 0
fi

begin
complete
[[ "$target" == /en/homepage ]]
curl_local -f -L -b "$work/cookies" "$base$target" >"$work/home"
grep -q '<title>Kimai' "$work/home"
curl_local -f -D "$work/session" -o /dev/null -b "$work/cookies" "$base/en/login"
[[ "$(location "$work/session")" == /en/homepage ]]
echo 'PASS: Browser session reaches the protected homepage as the linked account'

complete
[[ "$target" == /auth/oidc/failed ]]
[[ "$(curl_local -D "$work/failed-headers" -o "$work/failed" -w '%{http_code}' "$base$target")" == 401 ]]
grep -qi '^Cache-Control:.*no-store' "$work/failed-headers"
grep -q 'Try SSO again' "$work/failed"
grep -q 'href="/auth/oidc/start"' "$work/failed"
grep -q 'Back to Kimai login' "$work/failed"
grep -q 'href="/en/login"' "$work/failed"
if grep -q 'OIDC transaction missing from the browser session' "$work/failed"; then
    echo 'Unexpected internal diagnostic on the failure page' >&2
    exit 1
fi
echo 'PASS: The themed failure page offers retry and login actions without diagnostics'
echo 'PASS: An already consumed authorization response is rejected'

curl_local -f -o /dev/null -b "$work/cookies" -c "$work/cookies" "$base/en/logout"
curl_local -f -b "$work/cookies" "$base/en/login" >"$work/oidc-logged-out"
grep -q 'name="_password"' "$work/oidc-logged-out"
echo 'PASS: Local logout clears the OIDC-authenticated session'

if [[ -n "${TEST_FORM_PASSWORD:-}" ]]; then
    rm -f "$work/cookies"
    curl_local -f -c "$work/cookies" "$base/en/login" >"$work/form"
    csrf=$(sed -n 's/.*name="_csrf_token" value="\([^"]*\)".*/\1/p' "$work/form")
    [[ -n "$csrf" ]]
    curl_local -f -D "$work/form-post" -o /dev/null -b "$work/cookies" -c "$work/cookies" \
        --data-urlencode '_username=oidc-fixture' --data-urlencode "_password=$TEST_FORM_PASSWORD" \
        --data-urlencode "_csrf_token=$csrf" "$base/en/login_check"
    curl_local -f -D "$work/session" -o /dev/null -b "$work/cookies" "$base/en/login"
    [[ "$(location "$work/session")" == /en/homepage ]]
    curl_local -f -o /dev/null -b "$work/cookies" -c "$work/cookies" "$base/en/logout"
    curl_local -f -b "$work/cookies" "$base/en/login" >"$work/logged-out"
    grep -q 'name="_password"' "$work/logged-out"
    echo 'PASS: Existing local form login and logout continue to work'
fi

if [[ -n "${CHECK_TOTP:-}" ]]; then
    test_secret=$(openssl rand -hex 12 | tr '0189' 'ABCD')
    docker exec -u www-data -w /opt/kimai "$app" php bin/console dbal:run-sql \
        "UPDATE kimai2_users SET totp_enabled = 1, totp_secret = '$test_secret' WHERE username = 'oidc-fixture'" >/dev/null
    rm -f "$work/cookies"
    begin
    complete
    curl_local -f -D "$work/protected" -o /dev/null -b "$work/cookies" "$base$target"
    [[ "$(location "$work/protected")" == */auth/2fa* ]]
    two_factor=$(location "$work/protected")
    two_factor=${two_factor#"$base"}
    [[ "$two_factor" == /en/auth/2fa ]]
    curl_local -f -b "$work/cookies" -c "$work/cookies" "$base$two_factor" >"$work/totp"
    csrf=$(sed -n 's/.*name="_csrf_token" value="\([^"]*\)".*/\1/p' "$work/totp")
    [[ -n "$csrf" ]]
    code=$(TEST_TOTP_SECRET="$test_secret" python3 - <<'TOTP'
import base64, hashlib, hmac, os, struct, time
key = base64.b32decode(os.environ["TEST_TOTP_SECRET"].upper())
digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
offset = digest[-1] & 15
print(f"{(int.from_bytes(digest[offset:offset+4], 'big') & 0x7fffffff) % 1000000:06d}")
TOTP
    )
    curl_local -f -o /dev/null -b "$work/cookies" -c "$work/cookies" \
        --data-urlencode "_auth_code=$code" --data-urlencode "_csrf_token=$csrf" "$base${two_factor}_check"
    curl_local -f -D "$work/session" -o /dev/null -b "$work/cookies" "$base/en/login"
    [[ "$(location "$work/session")" == /en/homepage ]]
    echo 'PASS: Kimai TOTP is required and a valid code completes OIDC sign-in'
fi
