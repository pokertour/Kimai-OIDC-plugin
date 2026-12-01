<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Oidc;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class Client
{
    private const SESSION_KEY = 'kimai_oidc.transaction';
    private const MAX_AGE = 600;

    public function __construct(
        private readonly Settings $settings,
        private readonly HttpClientInterface $http,
        private readonly IdToken $idToken,
    ) {
    }

    public function begin(Request $request): string
    {
        $config = $this->settings->get();
        $provider = $this->discover($config);
        $transaction = [
            'state' => IdToken::encode(random_bytes(32)),
            'nonce' => IdToken::encode(random_bytes(32)),
            'verifier' => IdToken::encode(random_bytes(32)),
            'created' => time(),
            'issuer' => $config['issuer'],
            'client_id' => $config['client_id'],
            'redirect_uri' => $config['redirect_uri'],
        ];
        $request->getSession()->set(self::SESSION_KEY, $transaction);
        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $config['client_id'],
            'redirect_uri' => $config['redirect_uri'],
            'scope' => implode(' ', array_unique(['openid', ...$config['scopes']])),
            'state' => $transaction['state'],
            'nonce' => $transaction['nonce'],
            'code_challenge' => IdToken::encode(hash('sha256', $transaction['verifier'], true)),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return $provider['authorization_endpoint'] . '?' . $query;
    }

    /** @return array<string, mixed> */
    public function complete(Request $request): array
    {
        $config = $this->settings->get();
        $session = $request->getSession();
        $transaction = $session->get(self::SESSION_KEY);
        $query = $request->query->all();

        if (!is_array($transaction)) {
            throw new FlowException('OIDC transaction missing from the browser session.');
        }
        if (!is_string($query['state'] ?? null) || !hash_equals($transaction['state'], $query['state'])) {
            throw new FlowException('OIDC callback state does not match the browser session.');
        }

        $session->remove(self::SESSION_KEY);
        if ($transaction['created'] < time() - self::MAX_AGE
            || $transaction['issuer'] !== $config['issuer']
            || $transaction['client_id'] !== $config['client_id']
            || $transaction['redirect_uri'] !== $config['redirect_uri']
            || array_key_exists('error', $query)
            || !is_string($query['code'] ?? null) || $query['code'] === '' || strlen($query['code']) > 8192
            || (array_key_exists('iss', $query) && $query['iss'] !== $config['issuer'])
        ) {
            throw new FlowException('Invalid OIDC authorization response.');
        }

        $provider = $this->discover($config);
        if (($provider['authorization_response_iss_parameter_supported'] ?? false) === true
            && ($query['iss'] ?? null) !== $config['issuer']
        ) {
            throw new FlowException('Missing OIDC response issuer.');
        }

        $token = $this->json('POST', $provider['token_endpoint'], $this->settings->tokenOptions([
            'grant_type' => 'authorization_code',
            'code' => $query['code'],
            'redirect_uri' => $config['redirect_uri'],
            'code_verifier' => $transaction['verifier'],
        ]));
        if (!is_string($token['id_token'] ?? null) || isset($token['error'])) {
            throw new FlowException('Invalid OIDC token endpoint response.');
        }

        $jwks = $this->json('GET', $provider['jwks_uri']);
        if (!is_array($jwks['keys'] ?? null) || !array_is_list($jwks['keys'])) {
            throw new FlowException('Invalid OIDC key set.');
        }

        return $this->idToken->verify(
            $token['id_token'],
            $jwks['keys'],
            $config,
            $transaction['nonce'],
            is_string($token['access_token'] ?? null) ? $token['access_token'] : null,
        );
    }

    private function discover(array $config): array
    {
        $issuer = $config['issuer'];
        $origin = Settings::origin($issuer);
        $provider = $this->json('GET', rtrim($issuer, '/') . '/.well-known/openid-configuration');
        if (($provider['issuer'] ?? null) !== $issuer) {
            throw new FlowException('OIDC discovery issuer mismatch.');
        }

        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $name) {
            if (!is_string($provider[$name] ?? null) || Settings::origin($provider[$name]) !== $origin) {
                throw new FlowException('Unexpected OIDC endpoint origin.');
            }
        }

        return $provider;
    }

    private function json(string $method, string $url, array $options = []): array
    {
        $response = $this->http->request($method, $url, $options + [
            'headers' => ['Accept' => 'application/json'],
            'max_redirects' => 0,
            'timeout' => 5,
            'max_duration' => 10,
            'on_progress' => static function (int $downloaded, int $size): void {
                if ($downloaded > 262144 || $size > 262144) {
                    throw new FlowException('OIDC response is too large.');
                }
            },
        ]);
        if ($response->getStatusCode() !== 200) {
            throw new FlowException(match ($method) {
                'POST' => 'OIDC token endpoint rejected the code exchange.',
                default => 'OIDC discovery or signing-key endpoint rejected the request.',
            });
        }

        return $response->toArray();
    }
}
