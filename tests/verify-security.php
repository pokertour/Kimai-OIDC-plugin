<?php

declare(strict_types=1);

use KimaiPlugin\OidcBundle\Security\OidcAuthenticator;

require getcwd() . '/vendor/autoload.php';

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }

    echo "PASS: $message\n";
}

$directory = $argv[1];
$baseline = json_decode(file_get_contents("$directory/baseline.json"), true, flags: JSON_THROW_ON_ERROR);
$plugin = json_decode(file_get_contents("$directory/plugin.json"), true, flags: JSON_THROW_ON_ERROR);
$baselineFirewalls = $baseline['security']['firewalls'];
check(array_keys($baselineFirewalls) === ['dev', 'api', 'secured_area'], 'Kimai firewall order');
$securedArea = $baselineFirewalls['secured_area'];
check(
    $securedArea['entry_point'] === 'form_login'
    && isset($securedArea['form_login'], $securedArea['two_factor'])
    && array_key_exists('kimai_ldap', $securedArea)
    && in_array(App\Saml\SamlAuthenticator::class, $securedArea['custom_authenticators'], true),
    'Baseline form entry point, form login, 2FA, LDAP and SAML configuration'
);
$baseline['security']['firewalls']['secured_area']['custom_authenticators'][] = OidcAuthenticator::class;
check($plugin === $baseline, 'Only the OIDC authenticator is appended to the full security configuration');

$baselineFirewall = file_get_contents("$directory/baseline-firewall");
$pluginFirewall = file_get_contents("$directory/plugin-firewall");
$apiFirewall = file_get_contents("$directory/api-firewall");
check(
    str_contains($baselineFirewall, App\Saml\SamlAuthenticator::class)
    && !str_contains($baselineFirewall, OidcAuthenticator::class)
    && str_contains($pluginFirewall, App\Saml\SamlAuthenticator::class)
    && substr_count($pluginFirewall, OidcAuthenticator::class) === 1
    && !str_contains($apiFirewall, OidcAuthenticator::class),
    'Compiled container retains SAML and registers the OIDC authenticator once on secured_area only'
);
