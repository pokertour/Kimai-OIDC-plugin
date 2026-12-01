# Kimai OpenID Connect

Sign in to Kimai through an OpenID Connect provider. The plugin adds an optional login button and uses Kimai's existing web firewall, local account, roles and two-factor authentication. The compatibility target is Kimai 2.71.0 with Symfony 6.4 and PHP 8.2 or newer with OpenSSL.

## Install

1. Unzip the release into Kimai's `var/plugins` directory. The resulting path must be `var/plugins/OidcBundle/OidcBundle.php`. Ensure the Kimai PHP user can read the entire bundle.
2. Register an OpenID Connect application for the **Authorization Code** grant with **PKCE S256** and **RS256** ID tokens. Register an exact HTTPS callback such as `https://time.example.com/auth/oidc/callback`. For Kimai served from a subdirectory, include that prefix in the URI.
3. Set the environment variables below in Kimai's runtime, through your deployment's configuration and secret store. A local deployment can use its private, untracked Symfony dotenv override. Apply the same settings to the web and console processes.
4. Clear the production cache as the Kimai PHP user. Reload PHP workers if the deployment uses cached environment variables or OPcache. Visit the login page with JavaScript enabled.

```sh
APP_ENV=prod php bin/console cache:clear
APP_ENV=prod php bin/console debug:router kimai_oidc_callback
APP_ENV=prod php bin/console debug:firewall secured_area
```

## Configuration

Set `KIMAI_OIDC_ENABLED=1` to enable OIDC. Supply the JSON object below as the value of `KIMAI_OIDC_CONFIG`. Store the provider secret in `KIMAI_OIDC_CLIENT_SECRET` when using a confidential client.

```json
{
  "issuer": "https://identity.example.com/realms/example",
  "client_id": "kimai",
  "redirect_uri": "https://time.example.com/auth/oidc/callback",
  "client_auth": "client_secret_basic",
  "scopes": ["profile", "email", "kimai:access"],
  "button_label": "Sign in with Example SSO",
  "button_variant": "primary",
  "links": {
    "https://identity.example.com/realms/example": {
      "example-provider-subject": 42
    }
  },
  "claim_requirements": {
    "email_verified": true
  },
  "role_claim": "groups",
  "role_map": {
    "kimai-users": ["ROLE_USER"],
    "kimai-admins": ["ROLE_ADMIN"]
  }
}
```

| Setting | Behavior |
| --- | --- |
| `issuer` | Exact issuer from the provider's discovery document and ID token, including any tenant path or trailing slash. Kimai must be able to access it with valid TLS. |
| `client_id`, `redirect_uri` | The application's ID and exact registered callback. |
| `trusted_additional_audiences` | Optional list of explicitly trusted additional ID token audience values. The configured client ID must always be present. With multiple audiences, the signed `azp` must equal the configured client ID. |
| `client_auth` | `client_secret_basic` by default. Also supports `client_secret_post` and `none` for explicitly public PKCE clients. |
| `scopes` | Array of provider-defined scope strings. `openid` is always requested once. Scopes request claims and access from the provider. They do not grant Kimai permissions. |
| `button_label`, `button_variant` | Plain-text label and one of `outline-primary`, `primary`, `outline-secondary`. The button is added through Kimai's login theme event. |
| `link_by_verified_email` | Defaults to `false`. Set to `true` to match an existing Kimai account by exact email when there is no explicit link. The signed ID token must include the address and the boolean claim `email_verified: true`. Add `email` to the requested scopes and configure the provider to include both claims in the ID token. |
| `links` | Map of exact issuer to exact OIDC subject to existing Kimai numeric user ID. Obtain the subject from a trusted provider admin view or audit source for this particular client. |
| `claim_requirements` | Optional exact values for top-level claims in the signed ID token. The example uses a boolean `true`. Remove this rule if your provider cannot emit that claim and your access policy does not require it. |
| `role_claim`, `role_map` | Optional role gate. A string or list in the signed claim selects role grants. At least one value must map, and all explicit local roles beyond `ROLE_USER` must be covered. Kimai remains the authority for account roles. |

Explicit links take precedence and reserve their target accounts for their linked subjects. For email matching, enable `"link_by_verified_email": true` and omit `links` if you do not need any explicit links. Kimai and the identity provider must use exactly the same email address, including case. The plugin refuses unknown, ambiguous or disabled accounts and creates no accounts. The claim and role gates apply to both methods.

Enable email matching only with a trusted issuer whose email verification and address reassignment policies you control. The address is checked at each new login. If a verified address is reassigned at the provider, it can grant access to the matching Kimai account. Use explicit links for privileged accounts where address reassignment is possible. When restoring or reusing a database, review any explicit account IDs before re-enabling sign-in. Revoke active Kimai sessions separately when immediate offboarding is required.

### Provider settings

| Provider | Issuer and setup |
| --- | --- |
| Keycloak | `https://identity.example.com/realms/example`. Enable standard flow and require PKCE S256. Add client scopes or protocol mappers for any claims you consume. |
| Authentik | `https://identity.example.com/application/o/kimai/` for the default per-provider issuer mode. Use OAuth2/OpenID Provider with a signing key and map custom claims into the ID token. Copy the issuer exactly from discovery. |
| Zitadel | `https://identity.example.com` for a custom issuer. Select authorization code with PKCE and use the application's configured client authentication method. Zitadel can include the project ID and other application client IDs from the project in `aud`. Use a project dedicated to Kimai and add its project ID (not the organization ID) to `trusted_additional_audiences`. For email matching, enable **User Info inside ID Token** in the application token settings and request the `email` scope. Example custom scopes use fictional IDs `urn:zitadel:iam:org:id:123456789012345678` and `urn:zitadel:iam:org:project:roles`. A nested roles object needs a separate flat ID-token claim if you want to use the role gate. |
| Microsoft Entra ID | Use a tenant-specific v2 issuer such as `https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0`, a Web redirect URI and `client_secret_post`. Configure optional ID-token claims or app roles as needed. Group overage responses do not themselves grant access. |

The supported discovery profile uses a single issuer per Kimai deployment, HTTPS endpoints on its origin, top-level GET callbacks, and trusted RSA signing keys with a `kid`. Configure the provider to place all required claims in the ID token. For a provider hosted on a private network, install its CA in the Kimai runtime's trust store where needed. The plugin verifies TLS and rejects outbound redirects.

Use a normal SameSite=Lax session cookie policy for the cross-site top-level callback and Secure cookies on HTTPS. Configure the web server and upstream proxies to omit or redact query strings on `/auth/oidc/callback` so authorization codes do not appear in access logs. The plugin stores a short-lived single-use transaction in the browser's server-side session and does not persist provider tokens.

## Diagnose a failed sign-in

After reproducing the failure, check the last entries in Kimai's `var/log/oidc.log`. The plugin records the failing step and a fixed diagnostic message. The log excludes tokens, authorization codes, email addresses and the provider response body.

## Logout and rollback

Use Kimai's ordinary logout to end the local session. The provider session is managed by the provider, so a later OIDC sign-in may reuse it.

Set `KIMAI_OIDC_ENABLED=0` and reload the runtime environment to hide the button and disable OIDC sign-in. To remove the authenticator from the firewall, add `var/plugins/OidcBundle/.disabled` and run `APP_ENV=prod php bin/console cache:clear`. This plugin adds no database tables. Existing sessions follow Kimai's usual session lifecycle.

## Development and validation

The bundle appends its authenticator configuration before Symfony processes extensions. Appending preserves `dev`, `api` and `secured_area` order, and retains Kimai's SAML authenticator and form entry point.

Run the protocol and firewall regression checks on the target Kimai release:

```sh
docker run --rm --entrypoint bash \
  -e APP_SECRET=integration-test-only \
  -e 'DATABASE_URL=mysql://unused:unused@localhost/unused?serverVersion=11.4.0-MariaDB' \
  -v "$PWD:/poc:ro" -w /opt/kimai kimai/kimai2:2.71.0 \
  -c 'set -e; cp -R /poc/OidcBundle var/plugins/; php bin/console lint:container; bash /poc/tests/security-integration.sh'
```

Run `bash tests/end-to-end.sh` to exercise a disposable Kimai instance, MariaDB and a local HTTPS OIDC fixture. Run `bash scripts/package.sh` to produce the versioned installable ZIP in `dist/`. CI runs both suites and uploads that ZIP.

The code is licensed under AGPL-3.0-or-later. See [LICENSE](LICENSE).
