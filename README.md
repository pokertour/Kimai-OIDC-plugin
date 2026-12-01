# Kimai OIDC plugin

This proof of concept registers an inert Symfony Security authenticator on Kimai's `secured_area` firewall. It supports no requests and exposes no routes. The validation target is Kimai 2.71.0 with Symfony SecurityBundle 6.4.48.

## How registration works

Kimai discovers `var/plugins/OidcBundle/OidcBundle.php` through its existing `KimaiPlugin\\` Composer mapping. The class implements Kimai's `PluginInterface`, and the bundle ships the required `extra.kimai` metadata in `composer.json`. Kimai skips dynamic plugin discovery in its `test` environment, so the integration test uses `prod` on a disposable installation.

Symfony calls `PrependExtensionInterface::prepend()` before processing extension configuration. The plugin uses that hook to register the service and calls `loadFromExtension()` to **append** a security configuration fragment after Kimai's configuration. Symfony merges the named `secured_area` firewall and appends the new ID to the scalar list of custom authenticators. Using `prependExtensionConfig()` here would define `secured_area` first. Symfony disallows new firewall keys in later fragments, so Kimai's subsequent `dev` and `api` definitions would be rejected.

The integration test compares the full normalized security configuration and inspects the authenticator instances in the compiled firewall. The form entry point, SAML, LDAP, 2FA and API settings are covered by that comparison. Live SAML, LDAP and 2FA sign-ins require their own configured test services and accounts.

## Install on a disposable Kimai instance

Copy the `OidcBundle` directory as `var/plugins/OidcBundle` under the Kimai root. Use your installation's PHP user for console commands.

```sh
APP_ENV=prod php bin/console cache:clear
APP_ENV=prod php bin/console debug:config security
APP_ENV=prod php bin/console debug:firewall
APP_ENV=prod php bin/console debug:firewall secured_area
APP_ENV=prod php bin/console debug:firewall api
```

The firewall order should be `dev`, `api`, `secured_area`. The `secured_area` authenticator list should include both `App\Saml\SamlAuthenticator` and `KimaiPlugin\OidcBundle\Security\InertAuthenticator`. The API firewall should contain no OIDC authenticator.

## Run the integration test

From this repository, run the test in the pinned Kimai image. The test compiles a baseline with the plugin disabled, then enables it and recompiles. It also checks that the authenticator ignores representative requests and fails closed if called directly. The console checks do not connect to a database.

```sh
docker run --rm --entrypoint bash \
  -e APP_SECRET=integration-test-only \
  -e 'DATABASE_URL=mysql://unused:unused@localhost/unused?serverVersion=11.4.0-MariaDB' \
  -v "$PWD:/poc:ro" -w /opt/kimai kimai/kimai2:2.71.0 \
  -c 'set -e; cp -R /poc/OidcBundle var/plugins/; bash /poc/tests/security-integration.sh'
```

## Roll back

From the Kimai root, disable bundle discovery and rebuild the cache.

```sh
touch var/plugins/OidcBundle/.disabled
APP_ENV=prod php bin/console cache:clear
APP_ENV=prod php bin/console debug:firewall secured_area
```

Confirm that SAML remains listed and the inert authenticator is absent. The bundle requires no database changes. To re-enable it, remove `.disabled` and clear the cache again.

The code is licensed under AGPL-3.0-or-later. See [LICENSE](LICENSE).
