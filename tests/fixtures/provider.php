<?php

declare(strict_types=1);

// An isolated, single-process HTTPS fixture. Never deploy this provider.
function base64Url(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

$issuer = 'https://oidc-provider:9443';
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
$rsa = openssl_pkey_get_details($key)['rsa'];
$codes = [];
$server = stream_socket_server('tls://0.0.0.0:9443', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, stream_context_create([
    'ssl' => ['local_cert' => $argv[1], 'local_pk' => $argv[2]],
]));
if ($server === false) {
    throw new RuntimeException($error);
}

while ($connection = @stream_socket_accept($server, -1)) {
    stream_set_timeout($connection, 5);
    [$method, $uri] = explode(' ', trim(fgets($connection) ?: '  '));
    $headers = [];
    while (($line = fgets($connection)) !== false && trim($line) !== '') {
        [$name, $value] = explode(':', $line, 2);
        $headers[strtolower($name)] = trim($value);
    }
    $length = (int) ($headers['content-length'] ?? 0);
    $body = $length > 0 ? stream_get_contents($connection, $length) : '';
    $status = '200 OK';
    $response = ['error' => 'invalid_request'];
    $extraHeader = '';
    if ($method === 'GET') {
        $path = parse_url($uri, PHP_URL_PATH);
        if ($path === '/.well-known/openid-configuration') {
            $response = [
                'issuer' => $issuer,
                'authorization_endpoint' => "$issuer/authorize",
                'token_endpoint' => "$issuer/token",
                'jwks_uri' => "$issuer/keys",
                'authorization_response_iss_parameter_supported' => true,
            ];
        } elseif ($path === '/keys') {
            $response = ['keys' => [[
                'kid' => 'fixture-key', 'kty' => 'RSA', 'alg' => 'RS256',
                'n' => base64Url($rsa['n']), 'e' => base64Url($rsa['e']),
            ]]];
        } elseif ($path === '/authorize') {
            parse_str(parse_url($uri, PHP_URL_QUERY) ?? '', $query);
            if (($query['code_challenge_method'] ?? null) === 'S256'
                && ($query['scope'] ?? null) === 'openid profile fixture:scope'
                && ($query['client_id'] ?? null) === 'fixture-client'
                && str_starts_with($query['redirect_uri'] ?? '', 'https://time.example.com/auth/oidc/callback')
            ) {
                $code = base64Url(random_bytes(24));
                $codes[$code] = $query;
                $status = '302 Found';
                $extraHeader = 'Location: ' . $query['redirect_uri'] . '?' . http_build_query([
                    'code' => $code, 'state' => $query['state'], 'iss' => $issuer,
                ]) . "\r\n";
                $response = [];
            }
        }
    } elseif ($method === 'POST' && $uri === '/token') {
        parse_str($body, $params);
        $code = $params['code'] ?? '';
        $query = $codes[$code] ?? null;
        unset($codes[$code]);
        if ($query !== null && ($headers['authorization'] ?? '') === 'Basic ' . base64_encode('fixture-client:fixture-secret')
            && ($params['grant_type'] ?? null) === 'authorization_code'
            && ($params['redirect_uri'] ?? null) === $query['redirect_uri']
            && base64Url(hash('sha256', $params['code_verifier'] ?? '', true)) === $query['code_challenge']
        ) {
            clearstatcache();
            $message = base64Url(json_encode(['alg' => 'RS256', 'kid' => 'fixture-key'], JSON_THROW_ON_ERROR))
                . '.' . base64Url(json_encode([
                    'iss' => $issuer, 'sub' => 'fixture-subject',
                    'aud' => [$query['client_id'], 'fixture-project'], 'azp' => $query['client_id'],
                    'nonce' => $query['nonce'], 'iat' => time(), 'exp' => time() + 300,
                    'groups' => ['fixture-admins'],
                    'email' => 'oidc-fixture@example.com',
                    'email_verified' => !is_file('/tmp/fixture-unverified-email'),
                ], JSON_THROW_ON_ERROR));
            openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256);
            $response = ['id_token' => $message . '.' . base64Url($signature)];
        }
    }

    $body = json_encode($response, JSON_THROW_ON_ERROR);
    fwrite($connection, "HTTP/1.1 $status\r\n${extraHeader}Content-Type: application/json\r\nContent-Length: " . strlen($body)
        . "\r\nConnection: close\r\n\r\n" . $body);
    fclose($connection);
}
