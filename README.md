# OpenID Connect for Kimai

Add a **Sign in with SSO** button to Kimai and let users sign in to their existing accounts through an OpenID Connect provider. The plugin supports custom scopes and button labels, uses Kimai's existing roles and two-factor authentication, and requires no changes to Kimai core.

**Compatibility target:** Kimai 2.71.0, Symfony 6.4, and PHP 8.2+ with OpenSSL.

[Quick start](#quick-start) · [Account matching](#account-matching) · [Provider setup](#provider-setup) · [Troubleshooting](#troubleshooting)

## Quick start

### 1. Install the plugin

Extract the versioned plugin ZIP into `var/plugins/` in your Kimai installation. If you downloaded the whole GitHub repository, copy only the `OidcBundle/` directory. The final path should be:

```text
var/plugins/OidcBundle/OidcBundle.php
```

The PHP runtime must be able to read the bundle. With the LinuxServer Kimai image, the plugin directory is typically `/config/www/var/plugins/` inside the container.

### 2. Register an OIDC application

Create a web application with **Authorization Code**, **PKCE S256**, and **RS256** ID tokens. Register this exact redirect URI with your own Kimai hostname and, if applicable, your installation's URL prefix:

```text
https://time.example.com/auth/oidc/callback
```

Copy the issuer exactly as published by discovery, including any tenant path or trailing slash. Use the provider's [setup notes](#provider-setup) for client authentication and claim settings.

### 3. Configure Kimai

For a public PKCE client that supplies a verified email in its ID token, add this example under the Kimai service in Docker Compose. Replace the issuer, client ID, and callback with your values.

```yaml
environment:
  KIMAI_OIDC_ENABLED: "1"
  KIMAI_OIDC_CONFIG: >-
    {
      "issuer": "https://identity.example.com",
      "client_id": "example-client-id",
      "redirect_uri": "https://time.example.com/auth/oidc/callback",
      "client_auth": "none",
      "scopes": ["profile", "email"],
      "button_label": "Sign in with SSO",
      "button_variant": "primary",
      "link_by_verified_email": true
    }
```

Keep your other service settings and match the existing YAML style. If you use an `environment:` list, set these as `KEY=VALUE` entries. On a non-container installation, set the same variables in the PHP runtime or a private, untracked `.env.local` at the Kimai root. Store a confidential client's secret in `KIMAI_OIDC_CLIENT_SECRET` and set `client_auth` to the method required by your provider.

### 4. Test sign-in

Make sure your test user already has an active Kimai account. Apply the environment changes, recreating the container if needed, then clear the production cache from the Kimai root as the PHP runtime user:

```sh
APP_ENV=prod php bin/console cache:clear
APP_ENV=prod php bin/console debug:router kimai_oidc_callback
```

If your deployment caches environment values or PHP code, reload its PHP workers. Open Kimai's login page in a private browser window with JavaScript enabled and click the SSO button.

## Account matching

**Users must already have an active Kimai account.** An identity provider can authenticate a user and allow access to the application, but Kimai still needs a matching account before it can open a session. The plugin does not create accounts. Kimai manages account roles and two-factor authentication.

| Method | Configuration | When to use it |
| --- | --- | --- |
| Verified email | Enable `link_by_verified_email` and request the `email` scope. The signed ID token must include the same address as Kimai, including case, and the boolean claim `email_verified: true`. | Use with an issuer whose verification and email reassignment policies you control. |
| Explicit subject link | Map the exact issuer and the OIDC subject (`sub`) to an existing Kimai numeric user ID. Obtain the subject from a trusted source at the provider. | Use when you want a durable identity match, especially for privileged accounts. |

For example, add this field to `KIMAI_OIDC_CONFIG` to link a specific identity:

```json
{
  "links": {
    "https://identity.example.com": {
      "example-provider-subject": 42
    }
  }
}
```

Explicit links take precedence and reserve those accounts for their linked subjects. Email matching checks the address at each sign-in and refuses missing, ambiguous or disabled accounts. If an address is reassigned at the provider, its new verified owner may gain access to the matching Kimai account. Revoke active Kimai sessions separately when you need immediate offboarding. Review explicit IDs after restoring a database.

## Provider setup

### Zitadel

1. Create a **Web** application in a project dedicated to Kimai and select **PKCE**. Set `client_auth` to `none`.
2. To match by email, enable **User Info inside ID Token** in **Token Settings** and request the `email` scope.
3. If your deployment requires an organization scope to select the upstream identity provider, add it to `scopes`. For example, `urn:zitadel:iam:org:id:123456789012345678` uses a fictional organization ID.
4. Zitadel can include the project ID and other application client IDs from the project in the token's `aud` claim. If the diagnostic log reports an unconfigured additional audience, copy the **project ID** from the project that contains the Kimai client and add it to `trusted_additional_audiences`. Keep the organization ID in the scope. Trust other client IDs only if they are expected and belong to your intended trust boundary.

```json
{
  "scopes": ["profile", "email", "urn:zitadel:iam:org:id:123456789012345678"],
  "trusted_additional_audiences": ["234567890123456789"]
}
```

This excerpt uses fictional IDs and belongs inside your existing configuration. If Zitadel federates to Microsoft 365 or another identity provider, Kimai's issuer and client settings still point to Zitadel. For optional role gating, emit a flat string or string list in the ID token. Nested project-role objects cannot be used directly, including ones requested with `urn:zitadel:iam:org:project:roles`.

### Other providers

| Provider | Setup |
| --- | --- |
| Keycloak | Use the realm issuer, for example `https://identity.example.com/realms/example`. Enable standard flow and PKCE S256. Add client scopes or protocol mappers to emit required ID-token claims. |
| Authentik | For per-provider issuer mode, use the exact discovery issuer, for example `https://identity.example.com/application/o/kimai/`. Select an OAuth2/OpenID provider with an RSA signing key and configure the required ID-token claims. |
| Microsoft Entra ID | Use a tenant-specific v2 issuer such as `https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0`, a Web callback and `client_secret_post`. Configure optional ID-token claims or app roles if needed. Group overage responses do not grant access. |

The supported discovery profile uses a single issuer per deployment, HTTPS endpoints on that issuer's origin, top-level GET callbacks, and RSA signing keys with a `kid`. Make all required claims available in the ID token. For a private issuer, add its CA to the PHP runtime's trust store. The plugin verifies TLS and rejects outbound redirects.

## Configuration reference

| JSON field | Purpose |
| --- | --- |
| `issuer`, `client_id`, `redirect_uri` | Exact discovery issuer, application client ID, and registered HTTPS callback. These are required. |
| `client_auth` | `client_secret_basic` by default. Also supports `client_secret_post` and `none` for public PKCE clients. Use `KIMAI_OIDC_CLIENT_SECRET` for confidential clients. |
| `scopes` | List of standard or custom scopes. The plugin adds `openid` once. Scopes request claims or access from the provider. Kimai permissions are managed locally. |
| `button_label`, `button_variant` | Plain-text label and one of `outline-primary` (default), `primary`, or `outline-secondary`. |
| `link_by_verified_email`, `links` | Select one or both [account matching methods](#account-matching). Email matching is off by default. |
| `trusted_additional_audiences` | List of additional trusted values in the ID token's `aud` claim. The configured client ID must always be present. When there is more than one audience, signed `azp` must equal the configured client ID. |
| `claim_requirements` | Optional exact values for top-level signed claims, for example `{"email_verified": true}`. |
| `role_claim`, `role_map` | Optional sign-in gate. Map values from a signed string or list claim (default `groups`) to permitted local roles. At least one value must map and every explicit local role beyond `ROLE_USER` must be covered. The mapping does not assign roles. |

## Troubleshooting

After reproducing a failed login, check the most recent `reason` in `var/log/oidc.log` inside the Kimai installation. The log records fixed diagnostic messages and excludes tokens, authorization codes, email addresses and provider response bodies.

| Symptom or log reason | What to check |
| --- | --- |
| SSO button is missing | Check the plugin path, valid JSON, `KIMAI_OIDC_ENABLED=1`, PHP worker environment, cache and browser JavaScript. |
| Transaction or state is missing | Start a new sign-in from Kimai. Check that the callback uses the same public host and that the session cookie can be sent on the cross-site callback. Use `SameSite=Lax` and secure cookies on HTTPS. |
| Token endpoint rejects the exchange | Check the exact callback URI, client authentication method and PKCE S256 configuration. For a confidential client, check the secret in the runtime. |
| Additional audience is unconfigured | Verify the expected audience values with your provider. See [Zitadel setup](#zitadel) for project IDs. |
| Email missing, unverified, or account unavailable | Check that the signed ID token contains the email and verification claim, and that an eligible Kimai account exists with the exact address. |

Configure your web server and proxies to omit or redact query strings on `/auth/oidc/callback` so authorization codes stay out of access logs. The plugin keeps a short-lived, single-use transaction in the server-side session and does not persist provider tokens.

## Logout and rollback

Kimai's ordinary logout ends the local session. The provider may retain its own session and reuse it during the next SSO sign-in.

To disable OIDC, set `KIMAI_OIDC_ENABLED=0` and apply the new runtime environment. To remove the authenticator from the firewall, add `var/plugins/OidcBundle/.disabled` and clear Kimai's production cache. The plugin adds no database tables. Existing sessions follow Kimai's usual lifecycle.

## Development

The plugin appends one authenticator to `secured_area` while preserving the existing firewall order, SAML authenticator and form login entry point.

Run the protocol and firewall regression checks on the target Kimai release:

```sh
docker run --rm --entrypoint bash \
  -e APP_SECRET=integration-test-only \
  -e 'DATABASE_URL=mysql://unused:unused@localhost/unused?serverVersion=11.4.0-MariaDB' \
  -v "$PWD:/poc:ro" -w /opt/kimai kimai/kimai2:2.71.0 \
  -c 'set -e; cp -R /poc/OidcBundle var/plugins/; php bin/console lint:container; bash /poc/tests/security-integration.sh'
```

Run `bash tests/end-to-end.sh` for an end-to-end test against disposable Kimai, MariaDB and HTTPS OIDC services. Run `bash scripts/package.sh` to build the installable ZIP in `dist/`. GitHub Actions runs both test suites and uploads the ZIP.

## License

[AGPL-3.0-or-later](LICENSE).
