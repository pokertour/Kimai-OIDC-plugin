<?php

declare(strict_types=1);

use KimaiPlugin\OidcBundle\Oidc\Client;
use KimaiPlugin\OidcBundle\Oidc\IdToken;
use KimaiPlugin\OidcBundle\Oidc\Settings;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

require getcwd() . '/vendor/autoload.php';

function check(bool $valid, string $message): void
{
    if (!$valid) {
        throw new RuntimeException($message);
    }

    echo "PASS: $message\n";
}

function reject(callable $attempt, string $message): void
{
    try {
        $attempt();
    } catch (UnexpectedValueException) {
        check(true, $message);
        return;
    }

    throw new RuntimeException("Unexpectedly accepted: $message");
}

$issuer = 'https://identity.example.com/realm/test';
$config = [
    'issuer' => $issuer,
    'client_id' => 'example-client',
    'redirect_uri' => 'https://time.example.com/auth/oidc/callback',
    'client_auth' => 'client_secret_post',
    'scopes' => ['profile', 'openid', 'custom:scope'],
];
$settings = new Settings(true, json_encode($config, JSON_THROW_ON_ERROR), 'test-only');
$metadata = [
    'issuer' => $issuer,
    'authorization_endpoint' => "$issuer/authorize",
    'token_endpoint' => "$issuer/token",
    'jwks_uri' => "$issuer/keys",
    'authorization_response_iss_parameter_supported' => true,
];

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
$rsa = openssl_pkey_get_details($key)['rsa'];
$jwk = ['kid' => 'test-key', 'kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256'];
foreach (['n', 'e'] as $name) {
    $jwk[$name] = IdToken::encode($rsa[$name]);
}

function sign(array $header, array $claims, OpenSSLAsymmetricKey $key): string
{
    $message = IdToken::encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.'
        . IdToken::encode(json_encode($claims, JSON_THROW_ON_ERROR));
    openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256);

    return $message . '.' . IdToken::encode($signature);
}

$header = ['alg' => 'RS256', 'kid' => $jwk['kid']];
$auth = [];
$claims = [];
$posts = 0;
$http = new MockHttpClient(static function (string $method, string $url, array $options) use (
    $issuer, &$metadata, &$posts, &$auth, &$claims, $key, $header, $jwk,
): MockResponse {
    check($options['max_redirects'] === 0, 'Outbound HTTP redirects are disabled');
    if ($url === "$issuer/token") {
        ++$posts;
        parse_str($options['body'], $body);
        check(
            $method === 'POST'
            && $body['grant_type'] === 'authorization_code'
            && $body['redirect_uri'] === $auth['redirect_uri']
            && $body['client_id'] === $auth['client_id']
            && $body['client_secret'] === 'test-only'
            && IdToken::encode(hash('sha256', $body['code_verifier'], true)) === $auth['code_challenge'],
            'Token exchange binds code to the redirect URI, client and PKCE verifier',
        );
        $payload = ['id_token' => sign($header, $claims, $key)];
    } else {
        $payload = match ($url) {
            "$issuer/.well-known/openid-configuration" => $metadata,
            "$issuer/keys" => ['keys' => [$jwk]],
            default => throw new RuntimeException('Unexpected outbound URL'),
        };
    }

    return new MockResponse(json_encode($payload, JSON_THROW_ON_ERROR));
});

$verifier = new IdToken();
$client = new Client($settings, $http, $verifier);
$session = new Session(new MockArraySessionStorage());
$start = Request::create('/auth/oidc/start');
$start->setSession($session);
parse_str(parse_url($client->begin($start), PHP_URL_QUERY), $auth);
check($auth['scope'] === 'openid profile custom:scope' && $auth['code_challenge_method'] === 'S256', 'Custom scopes and PKCE S256');
check($auth['redirect_uri'] === $config['redirect_uri'] && $auth['response_type'] === 'code', 'Configured callback and code flow');

$claims = [
    'iss' => $issuer,
    'sub' => 'test-subject',
    'aud' => $config['client_id'],
    'iat' => time(),
    'exp' => time() + 300,
    'nonce' => $auth['nonce'],
];
$callback = static function (array $overrides = []) use ($auth, $session, $issuer): Request {
    $request = Request::create('/auth/oidc/callback', parameters: $overrides + [
        'state' => $auth['state'],
        'code' => 'synthetic-authorization-code',
        'iss' => $issuer,
    ]);
    $request->setSession($session);

    return $request;
};
reject(fn () => $client->complete($callback(['state' => 'incorrect'])), 'Incorrect state is rejected');
$otherBrowser = $callback();
$otherBrowser->setSession(new Session(new MockArraySessionStorage()));
reject(fn () => $client->complete($otherBrowser), 'Callback without a browser transaction is rejected');
check($posts === 0, 'Invalid callbacks do not reach the token endpoint');
check($client->complete($callback()) === $claims, 'Signed identity is returned after a valid code exchange');
reject(fn () => $client->complete($callback()), 'Authorization callback replay is rejected');
check($posts === 1, 'Only one token exchange for the transaction');

foreach ([
    'issuer' => ['iss' => 'https://other.example.com'],
    'audience' => ['aud' => 'other-client'],
    'authorized party' => ['azp' => 'other-client'],
    'expired token' => ['exp' => time() - 1],
    'future token' => ['nbf' => time() + 120],
    'nonce' => ['nonce' => 'incorrect'],
    'missing subject' => ['sub' => ''],
    'access token hash' => ['at_hash' => 'incorrect'],
] as $name => $override) {
    reject(
        fn () => $verifier->verify(sign($header, $override + $claims, $key), [$jwk], $config, $auth['nonce'], null),
        "Invalid $name is rejected",
    );
}
$multiAudience = ['aud' => [$config['client_id'], 'example-project'], 'azp' => $config['client_id']] + $claims;
$trusted = $config + ['trusted_additional_audiences' => ['example-project']];
reject(fn () => $verifier->verify(sign($header, $multiAudience, $key), [$jwk], $config, $auth['nonce'], null), 'Unconfigured additional audience is rejected');
check($verifier->verify(sign($header, $multiAudience, $key), [$jwk], $trusted, $auth['nonce'], null) === $multiAudience, 'Configured project audience and matching authorized party are accepted');
$withoutAzp = $multiAudience;
unset($withoutAzp['azp']);
reject(fn () => $verifier->verify(sign($header, $withoutAzp, $key), [$jwk], $trusted, $auth['nonce'], null), 'Multiple audiences without an authorized party are rejected');
reject(fn () => $verifier->verify(sign($header, ['azp' => 'other-client'] + $multiAudience, $key), [$jwk], $trusted, $auth['nonce'], null), 'Multiple audiences with the wrong authorized party are rejected');
reject(fn () => $verifier->verify(sign($header, ['aud' => ['example-project']] + $multiAudience, $key), [$jwk], $trusted, $auth['nonce'], null), 'Trusting a project audience still requires the configured client ID');

$otherKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
reject(fn () => $verifier->verify(sign($header, $claims, $otherKey), [$jwk], $config, $auth['nonce'], null), 'Invalid RSA signature is rejected');
reject(fn () => $verifier->verify(sign(['alg' => 'none'] + $header, $claims, $key), [$jwk], $config, $auth['nonce'], null), 'Unapproved algorithm is rejected');
reject(fn () => $verifier->verify(sign($header, $claims, $key), [$jwk, $jwk], $config, $auth['nonce'], null), 'Ambiguous signing key is rejected');
$metadata['issuer'] = 'https://other.example.com';
reject(fn () => $client->begin($start), 'Discovery issuer mismatch is rejected');
$metadata['issuer'] = $issuer;
$metadata['token_endpoint'] = 'https://other.example.com/token';
reject(fn () => $client->begin($start), 'Cross-origin token endpoint is rejected');
