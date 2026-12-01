<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Oidc;

final class IdToken
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function decode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if ($decoded === false || $value === '' || self::encode($decoded) !== $value) {
            throw new FlowException('Invalid OIDC token encoding.');
        }

        return $decoded;
    }

    /** @return array<string, mixed> */
    public function verify(string $token, array $keys, array $config, string $nonce, ?string $accessToken): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || strlen($token) > 32768) {
            throw new FlowException('Invalid OIDC token.');
        }

        [$header, $payload, $signature] = $parts;
        $metadata = json_decode(self::decode($header), true, flags: JSON_THROW_ON_ERROR);
        if (($metadata['alg'] ?? null) !== 'RS256' || isset($metadata['crit'])
            || !is_string($metadata['kid'] ?? null) || $metadata['kid'] === ''
        ) {
            throw new FlowException('Unsupported OIDC token header.');
        }

        $matches = array_values(array_filter($keys, static fn ($key): bool =>
            is_array($key) && ($key['kid'] ?? null) === $metadata['kid']
        ));
        if (count($matches) !== 1) {
            throw new FlowException('Unknown or ambiguous OIDC signing key.');
        }

        $key = $matches[0];
        if (($key['kty'] ?? null) !== 'RSA' || ($key['use'] ?? 'sig') !== 'sig'
            || ($key['alg'] ?? 'RS256') !== 'RS256'
            || (isset($key['key_ops']) && (!is_array($key['key_ops']) || !in_array('verify', $key['key_ops'], true)))
            || !is_string($key['n'] ?? null) || !is_string($key['e'] ?? null)
        ) {
            throw new FlowException('Invalid OIDC signing key.');
        }

        $modulus = self::decode($key['n']);
        $exponent = self::decode($key['e']);
        if (strlen($modulus) < 256 || strlen($modulus) > 1024 || strlen($exponent) > 8) {
            throw new FlowException('Unsupported OIDC signing key size.');
        }

        $rsa = self::der(0x30, self::integer($modulus) . self::integer($exponent));
        $spki = self::der(0x30, hex2bin('300d06092a864886f70d0101010500') . self::der(0x03, "\0" . $rsa));
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki)) . "-----END PUBLIC KEY-----\n";
        $publicKey = openssl_pkey_get_public($pem);
        if ($publicKey === false || (openssl_pkey_get_details($publicKey)['bits'] ?? 0) < 2048
            || openssl_verify("$header.$payload", self::decode($signature), $publicKey, OPENSSL_ALGO_SHA256) !== 1
        ) {
            throw new FlowException('Invalid OIDC signature.');
        }

        $claims = json_decode(self::decode($payload), true, flags: JSON_THROW_ON_ERROR);
        $this->verifyClaims($claims, $config, $nonce);

        if (array_key_exists('at_hash', $claims) && ($accessToken === null
            || $claims['at_hash'] !== self::encode(substr(hash('sha256', $accessToken, true), 0, 16)))
        ) {
            throw new FlowException('Invalid OIDC access token hash.');
        }

        return $claims;
    }

    private function verifyClaims(array $claims, array $config, string $nonce): void
    {
        if (($claims['iss'] ?? null) !== $config['issuer']) {
            throw new FlowException('ID token issuer does not match the configured issuer.');
        }

        $audience = $claims['aud'] ?? [];
        $audience = is_string($audience) ? [$audience] : $audience;
        if (!is_array($audience) || !array_is_list($audience)
            || !in_array($config['client_id'], $audience, true)
        ) {
            throw new FlowException('ID token audience does not include the configured client ID.');
        }

        $additionalAudiences = $config['trusted_additional_audiences'] ?? [];
        foreach ($audience as $entry) {
            if ($entry !== $config['client_id'] && !in_array($entry, $additionalAudiences, true)) {
                throw new FlowException('ID token includes an unconfigured additional audience.');
            }
        }

        if ((count($audience) > 1 || array_key_exists('azp', $claims))
            && ($claims['azp'] ?? null) !== $config['client_id']
        ) {
            throw new FlowException('ID token authorized party does not match the configured client ID.');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '' || strlen($claims['sub']) > 255) {
            throw new FlowException('ID token subject is invalid.');
        }

        $now = time();
        if (!is_int($claims['exp'] ?? null) || $claims['exp'] <= $now) {
            throw new FlowException('ID token expiration is missing, invalid or expired.');
        }
        if (!is_int($claims['iat'] ?? null) || $claims['iat'] > $now + 60 || $claims['iat'] < $now - 660) {
            throw new FlowException('ID token issue time is invalid or outside the accepted window.');
        }
        if (array_key_exists('nbf', $claims) && (!is_int($claims['nbf']) || $claims['nbf'] > $now + 60)) {
            throw new FlowException('ID token is not yet valid or its not-before time is invalid.');
        }
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])) {
            throw new FlowException('ID token nonce does not match the browser session.');
        }
    }

    private static function integer(string $value): string
    {
        $value = ltrim($value, "\0");
        if ($value === '' || (ord($value[0]) & 0x80) !== 0) {
            $value = "\0" . $value;
        }

        return self::der(0x02, $value);
    }

    private static function der(int $tag, string $value): string
    {
        $length = strlen($value);
        if ($length < 128) {
            return chr($tag) . chr($length) . $value;
        }

        $bytes = ltrim(pack('N', $length), "\0");

        return chr($tag) . chr(0x80 | strlen($bytes)) . $bytes . $value;
    }
}
