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
            throw new \UnexpectedValueException('Invalid OIDC token encoding.');
        }

        return $decoded;
    }

    /** @return array<string, mixed> */
    public function verify(string $token, array $keys, array $config, string $nonce, ?string $accessToken): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || strlen($token) > 32768) {
            throw new \UnexpectedValueException('Invalid OIDC token.');
        }

        [$header, $payload, $signature] = $parts;
        $metadata = json_decode(self::decode($header), true, flags: JSON_THROW_ON_ERROR);
        if (($metadata['alg'] ?? null) !== 'RS256' || isset($metadata['crit'])
            || !is_string($metadata['kid'] ?? null) || $metadata['kid'] === ''
        ) {
            throw new \UnexpectedValueException('Unsupported OIDC token header.');
        }

        $matches = array_values(array_filter($keys, static fn ($key): bool =>
            is_array($key) && ($key['kid'] ?? null) === $metadata['kid']
        ));
        if (count($matches) !== 1) {
            throw new \UnexpectedValueException('Unknown or ambiguous OIDC signing key.');
        }

        $key = $matches[0];
        if (($key['kty'] ?? null) !== 'RSA' || ($key['use'] ?? 'sig') !== 'sig'
            || ($key['alg'] ?? 'RS256') !== 'RS256'
            || (isset($key['key_ops']) && (!is_array($key['key_ops']) || !in_array('verify', $key['key_ops'], true)))
            || !is_string($key['n'] ?? null) || !is_string($key['e'] ?? null)
        ) {
            throw new \UnexpectedValueException('Invalid OIDC signing key.');
        }

        $modulus = self::decode($key['n']);
        $exponent = self::decode($key['e']);
        if (strlen($modulus) < 256 || strlen($modulus) > 1024 || strlen($exponent) > 8) {
            throw new \UnexpectedValueException('Unsupported OIDC signing key size.');
        }

        $rsa = self::der(0x30, self::integer($modulus) . self::integer($exponent));
        $spki = self::der(0x30, hex2bin('300d06092a864886f70d0101010500') . self::der(0x03, "\0" . $rsa));
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki)) . "-----END PUBLIC KEY-----\n";
        $publicKey = openssl_pkey_get_public($pem);
        if ($publicKey === false || (openssl_pkey_get_details($publicKey)['bits'] ?? 0) < 2048
            || openssl_verify("$header.$payload", self::decode($signature), $publicKey, OPENSSL_ALGO_SHA256) !== 1
        ) {
            throw new \UnexpectedValueException('Invalid OIDC signature.');
        }

        $claims = json_decode(self::decode($payload), true, flags: JSON_THROW_ON_ERROR);
        $audience = $claims['aud'] ?? [];
        $audience = is_string($audience) ? [$audience] : $audience;
        $now = time();
        if (($claims['iss'] ?? null) !== $config['issuer']
            || !is_array($audience) || !array_is_list($audience)
            || count($audience) !== 1 || $audience[0] !== $config['client_id']
            || (array_key_exists('azp', $claims) && $claims['azp'] !== $config['client_id'])
            || !is_string($claims['sub'] ?? null) || $claims['sub'] === '' || strlen($claims['sub']) > 255
            || !is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || !is_int($claims['iat'] ?? null) || $claims['iat'] > $now + 60 || $claims['iat'] < $now - 660
            || (array_key_exists('nbf', $claims) && (!is_int($claims['nbf']) || $claims['nbf'] > $now + 60))
            || !is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])
        ) {
            throw new \UnexpectedValueException('Invalid OIDC claims.');
        }

        if (array_key_exists('at_hash', $claims) && ($accessToken === null
            || $claims['at_hash'] !== self::encode(substr(hash('sha256', $accessToken, true), 0, 16)))
        ) {
            throw new \UnexpectedValueException('Invalid OIDC access token hash.');
        }

        return $claims;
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
