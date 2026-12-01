#!/usr/bin/env bash
# Starts an isolated Kimai, MariaDB and disposable HTTPS provider.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
chmod 755 "$work"
project="kimai-oidc-test-$(openssl rand -hex 5)"
compose=(docker compose --project-name "$project" --file "$work/compose.yaml")
app="$project-kimai-1"
export TEST_FORM_PASSWORD
TEST_FORM_PASSWORD=$(openssl rand -hex 24)
export TEST_DB_PASSWORD
TEST_DB_PASSWORD=$(openssl rand -hex 24)
export TEST_APP_SECRET
TEST_APP_SECRET=$(openssl rand -hex 32)

cleanup() {
    local status=$?
    if ((status != 0)); then
        "${compose[@]}" ps >&2 || true
    fi
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$work"
    return "$status"
}
trap cleanup EXIT

mkdir "$work/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=OIDC integration test CA' \
    -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=oidc-provider' \
    -keyout "$work/tls/provider.key" -out "$work/provider.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:oidc-provider\nextendedKeyUsage=serverAuth\n' >"$work/leaf.ext"
openssl x509 -req -in "$work/provider.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
    -set_serial 1 -days 1 -extfile "$work/leaf.ext" -out "$work/tls/provider.crt" >/dev/null 2>&1
cp "$repo/tests/fixtures/provider.php" "$work/provider.php"

cat >"$work/compose.yaml" <<'YAML'
services:
  db:
    image: mariadb:11.4
    environment:
      MARIADB_DATABASE: kimai
      MARIADB_USER: kimai
      MARIADB_PASSWORD: ${TEST_DB_PASSWORD:?}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 3s
      timeout: 3s
      retries: 30
  oidc-provider:
    image: kimai/kimai2:2.71.0
    entrypoint: ["php", "/fixture/provider.php", "/tls/provider.crt", "/tls/provider.key"]
    command: []
    healthcheck:
      test: ["CMD", "curl", "--noproxy", "*", "--cacert", "/fixture/ca.crt", "-fsS", "https://oidc-provider:9443/.well-known/openid-configuration"]
      interval: 3s
      timeout: 3s
      retries: 20
    volumes:
      - ./provider.php:/fixture/provider.php:ro
      - ./ca.crt:/fixture/ca.crt:ro
      - ./tls:/tls:ro
  kimai:
    image: kimai/kimai2:2.71.0
    depends_on:
      db:
        condition: service_healthy
    environment:
      APP_SECRET: ${TEST_APP_SECRET:?}
      DATABASE_URL: mysql://kimai:${TEST_DB_PASSWORD:?}@db:3306/kimai?charset=utf8mb4&serverVersion=11.4.0-MariaDB
    ports:
      - "127.0.0.1::8001"
YAML

"${compose[@]}" up -d --wait --wait-timeout 120
base="http://$("${compose[@]}" port kimai 8001)"
docker cp "$work/ca.crt" "$app":/usr/local/share/ca-certificates/oidc-test.crt
docker exec "$app" update-ca-certificates >/dev/null
docker cp "$repo/OidcBundle" "$app":/opt/kimai/var/plugins/
docker exec "$app" chown -R www-data:www-data /opt/kimai/var/plugins/OidcBundle
console=(docker exec -u www-data -w /opt/kimai "$app" php bin/console)
"${console[@]}" cache:clear --no-ansi >/dev/null
"${console[@]}" kimai:user:create oidc-fixture oidc-fixture@example.com ROLE_ADMIN "$TEST_FORM_PASSWORD" >/dev/null

[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$base/auth/oidc/start")" == 404 ]]
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$base/auth/oidc/callback")" == 404 ]]
curl --noproxy '*' -fsS "$base/en/login" >"$work/disabled-login"
if grep -q 'data-oidc-url' "$work/disabled-login"; then
    echo 'Unexpected OIDC button while disabled' >&2
    exit 1
fi
echo 'PASS: OIDC routes and button are inactive by default'

docker exec -i -u www-data -w /opt/kimai "$app" sh -c 'umask 077; cat > .env.prod.local' <<'ENV'
KIMAI_OIDC_ENABLED=1
KIMAI_OIDC_CLIENT_SECRET=fixture-secret
KIMAI_OIDC_CONFIG='{"issuer":"https://oidc-provider:9443","client_id":"fixture-client","trusted_additional_audiences":["fixture-project"],"redirect_uri":"https://time.example.com/auth/oidc/callback","scopes":["profile","fixture:scope"],"button_label":"Company <SSO>","button_variant":"primary","links":{"https://oidc-provider:9443":{"fixture-subject":1}},"claim_requirements":{"email_verified":true},"role_claim":"groups","role_map":{"fixture-admins":["ROLE_ADMIN"]}}'
ENV

CHECK_TOTP=1 bash "$repo/tests/http-flow.sh" "$app" "$base"
docker exec -u www-data -w /opt/kimai "$app" sed -i 's/"ROLE_ADMIN"/"ROLE_USER"/' .env.prod.local
EXPECT_REJECTION=role bash "$repo/tests/http-flow.sh" "$app" "$base"
docker exec -u www-data -w /opt/kimai "$app" sed -i -e 's/"ROLE_USER"/"ROLE_ADMIN"/' \
    -e 's/"fixture-subject":1/"another-subject":1/' .env.prod.local
EXPECT_REJECTION=link bash "$repo/tests/http-flow.sh" "$app" "$base"

docker exec -u www-data -w /opt/kimai "$app" sed -i     -e 's/"claim_requirements":{"email_verified":true},/"link_by_verified_email":true,/' .env.prod.local
EXPECT_REJECTION=email-reserved bash "$repo/tests/http-flow.sh" "$app" "$base"

docker exec -u www-data -w /opt/kimai "$app" sed -i     -e 's|"links":{"https://oidc-provider:9443":{"another-subject":1}},||' .env.prod.local
"${console[@]}" dbal:run-sql "UPDATE kimai2_users SET totp_enabled = 0, totp_secret = NULL WHERE username = 'oidc-fixture'" >/dev/null
TEST_FORM_PASSWORD='' bash "$repo/tests/http-flow.sh" "$app" "$base"
echo 'PASS: A verified email opens the existing Kimai account without a subject link'

"${compose[@]}" exec -T oidc-provider touch /tmp/fixture-unverified-email
EXPECT_REJECTION=email-unverified bash "$repo/tests/http-flow.sh" "$app" "$base"
"${compose[@]}" exec -T oidc-provider rm /tmp/fixture-unverified-email
"${console[@]}" kimai:user:deactivate oidc-fixture >/dev/null
EXPECT_REJECTION=email-disabled bash "$repo/tests/http-flow.sh" "$app" "$base"

docker exec "$app" grep -F 'ID token email is not verified.' /opt/kimai/var/log/oidc.log >/dev/null
docker exec "$app" grep -F 'OIDC account is unavailable.' /opt/kimai/var/log/oidc.log >/dev/null
if docker exec "$app" grep -Eq 'fixture-secret|oidc-fixture@example.com|id_token' /opt/kimai/var/log/oidc.log; then
    echo 'Unexpected sensitive data in OIDC diagnostic log' >&2
    exit 1
fi
echo 'PASS: Diagnostics record safe reasons without provider data'
