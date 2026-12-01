# Codex development guide — Kimai OIDC Plugin

## Goal

Build an open-source, provider-neutral OpenID Connect (OIDC) authentication plugin for Kimai 2.x. Initial compatibility target: Kimai 2.71.0, Symfony 6.4.

Repository: https://github.com/pokertour/Kimai-OIDC-plugin
Plugin directory: `var/plugins/OidcBundle`
PHP namespace: `KimaiPlugin\OidcBundle`

**Hard requirement:** Do not patch Kimai core files. Stop and report if a safe plugin-only integration cannot be demonstrated.

## Known baseline (from a deployed Kimai 2.71.0 instance)

- Plugins are discovered by Kimai's `App\Kernel` as directories ending in `Bundle` and implementing `App\Plugin\PluginInterface`.
- Plugin PHP class naming: `KimaiPlugin\<BundleName>\<BundleName>`.
- Plugin routes load from `Resources/config/routes.{php,yaml}` or `config/routes.{php,yaml}`.
- `.disabled` prevents discovery of a plugin.
- The `secured_area` Symfony Security firewall is stateful, uses `entry_point: form_login`, and already defines `custom_authenticators: [App\Saml\SamlAuthenticator]`.
- Other firewalls include `api` and `dev`. Do not change their behavior or relative ordering.
- Symfony version on the baseline: 6.4.48.
- Symfony has OIDC token/userinfo handlers installed. **Those classes alone do not constitute an interactive Authorization Code client.**
- LinuxServer container example: `/app/www/var/plugins` resolves to persistent `/config/www/var/plugins`. Do not hardcode these paths into plugin runtime logic.
- `^/auth` routes are public according to baseline access-control config; verify route matching and firewall behavior.

## FIRST TASK: Security integration proof of concept

Do not start by implementing a complete OIDC login. First verify that a standalone Kimai plugin can add a Symfony Security authenticator to `secured_area` **without overwriting SAML or other configured authenticators**.

A proposed `PrependExtensionInterface` with `prependExtensionConfig('security', ['firewalls' => ['secured_area' => ['custom_authenticators' => [...]]]])` is a hypothesis, **not an established solution**. Check precisely how Symfony config normalizes and merges `custom_authenticators` arrays; inspect the actual Kimai 2.71.0 source and test the compiled container.

1. Examine Kimai 2.71.0 `App\Kernel`, plugin metadata, autoloading, `PluginInterface`, and security configuration from the matching upstream version.
2. Implement a minimal loadable `OidcBundle` with the correct metadata and `composer.json`/autoload conventions.
3. Test an entirely inert/disabled-by-default authenticator, or a harmless route, on a disposable Kimai instance. Never intercept real login requests during the POC.
4. Confirm existing SAML, LDAP, form login, 2FA and API flows remain configured as before.
5. Produce automated tests where feasible and reproducible manual validation commands (`debug:config security`, `debug:router`, etc.).
6. Document rollback (plugin `.disabled`, cache rebuild) and any discovered limitations.
7. Deliver the POC as a focused pull request; do not activate OIDC yet.

## Next phase, only if POC succeeds

Implement provider-agnostic OIDC with:

- Discovery and correct issuer verification.
- Authorization Code Flow + PKCE, state validation and nonce checks where relevant.
- Token endpoint and redirect URI safety; ID token cryptographic verification (signature, issuer, audience, expiry and relevant claims); fail closed.
- Configurable standard/custom scopes, including organization-specific Zitadel scopes as **examples with fake IDs**.
- Provider-neutral support targeting Zitadel, Authentik, Keycloak and Microsoft Entra ID.
- Identity linking by stable (`iss`, `sub`) with safe rules for existing accounts. Never silently link by unverified email; any email-based linking requires verified email and an explicit administrative policy.
- Configurable claim and role mapping without accidental privilege escalation.
- Secure secret handling and logging; no secrets or sensitive token contents in logs.
- Local logout; optional RP-initiated OIDC logout only when verified compatible.
- Coexistence with SAML, local login, LDAP and 2FA as supported by Kimai.
- Tests and GitHub Actions CI, English documentation, versioned installable plugin ZIPs.

## Reference work

- https://www.kimai.org/documentation/plugins.html
- https://www.kimai.org/documentation/plugin-management.html
- https://github.com/kimai/kimai/pull/5865
- https://github.com/kimai/kimai/pull/6044
- https://roadmap.kimai.org/posts/9/support-openid-connect
- https://symfony.com/doc/6.4/security.html
- https://openid.net/specs/openid-connect-core-1_0.html

The upstream PRs are references and may contain unresolved security and maintainability concerns. Check their current state, licensing, changed code and review discussions before copying anything. Do not copy upstream code without verifying license compatibility and attribution.

## Public-repository safety and quality

- **Never** commit actual domains, tenant or organization IDs, company names, private IPs, customer names, credentials, signing keys, OAuth/OIDC secrets, authorization codes, access tokens, ID tokens, cookies or production logs.
- Documentation and fixtures must use placeholders and `example.com`.
- Select/document an appropriate license before importing third-party code.
- Use readable PSR-12 PHP, explicit type declarations, small classes, tests, and minimal dependencies.
- Review backwards compatibility with the actual supported Kimai versions; do not claim Kimai 3 support without testing it.
- Prefer feature branches and draft PRs for unvalidated security work; do not make unreviewed changes to production.

## Expected output from first Codex run

A brief architecture report, an installable but inert `OidcBundle` POC, automated checks where practical, precise validation instructions, and a draft PR. Explicitly label confirmed behaviors versus assumptions. If the authenticator extension point does not work safely, stop at the documented blocker rather than patching Kimai core.
