<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Oidc;

final class Settings
{
    /** @var array<string, mixed>|null */
    private ?array $settings = null;

    public function __construct(
        public readonly bool $enabled,
        private readonly string $configuration,
        private readonly string $secret,
    ) {
    }

    /** @return array<string, mixed> */
    public function get(): array
    {
        if ($this->settings !== null) {
            return $this->settings;
        }

        $config = json_decode($this->configuration, true, flags: JSON_THROW_ON_ERROR);
        foreach (['issuer', 'client_id', 'redirect_uri'] as $name) {
            if (!is_string($config[$name] ?? null) || $config[$name] === '') {
                throw new FlowException('Missing OIDC configuration.');
            }
        }

        self::origin($config['issuer']);
        self::origin($config['redirect_uri']);
        if (!str_ends_with(parse_url($config['redirect_uri'], PHP_URL_PATH) ?? '', '/auth/oidc/callback')) {
            throw new FlowException('Invalid OIDC callback path.');
        }

        $config += [
            'scopes' => [],
            'trusted_additional_audiences' => [],
            'links' => [],
            'link_by_verified_email' => false,
            'button_label' => 'Sign in with OpenID Connect',
            'button_variant' => 'outline-primary',
            'client_auth' => 'client_secret_basic',
            'claim_requirements' => [],
            'role_claim' => 'groups',
            'role_map' => [],
        ];

        if (!is_array($config['scopes']) || !array_is_list($config['scopes'])
            || !is_bool($config['link_by_verified_email']) || !is_array($config['links']) || !is_array($config['claim_requirements'])
            || !is_array($config['role_map']) || !is_string($config['role_claim'])
            || !is_string($config['button_label']) || trim($config['button_label']) === ''
            || !in_array($config['button_variant'], ['outline-primary', 'primary', 'outline-secondary'], true)
            || !in_array($config['client_auth'], ['client_secret_basic', 'client_secret_post', 'none'], true)
            || ($config['client_auth'] !== 'none' && $this->secret === '')
        ) {
            throw new FlowException('Invalid OIDC configuration.');
        }

        $audiences = $config['trusted_additional_audiences'];
        if (!is_array($audiences) || !array_is_list($audiences)) {
            throw new FlowException('Invalid OIDC additional audience list.');
        }
        foreach ($audiences as $audience) {
            if (!is_string($audience) || trim($audience) === '') {
                throw new FlowException('Invalid OIDC additional audience.');
            }
        }

        foreach ($config['scopes'] as $scope) {
            if (!is_string($scope) || !preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $scope)) {
                throw new FlowException('Invalid OIDC scope.');
            }
        }

        foreach ($config['links'] as $links) {
            if (!is_array($links)) {
                throw new FlowException('Invalid OIDC account links.');
            }
        }

        foreach ($config['role_map'] as $roles) {
            if (!is_array($roles) || !array_is_list($roles) || $roles === []) {
                throw new FlowException('Invalid OIDC role mapping.');
            }
            foreach ($roles as $role) {
                if (!is_string($role) || !preg_match('/\AROLE_[A-Z0-9_]+\z/', $role)) {
                    throw new FlowException('Invalid OIDC role mapping.');
                }
            }
        }

        return $this->settings = $config;
    }

    /** @return array<string, mixed> */
    public function tokenOptions(array $body): array
    {
        $config = $this->get();
        if ($config['client_auth'] === 'client_secret_basic') {
            return [
                'auth_basic' => [urlencode($config['client_id']), urlencode($this->secret)],
                'body' => $body,
            ];
        }

        $body['client_id'] = $config['client_id'];
        if ($config['client_auth'] === 'client_secret_post') {
            $body['client_secret'] = $this->secret;
        }

        return ['body' => $body];
    }

    public static function origin(string $url): string
    {
        $parts = parse_url($url);
        if (!filter_var($url, FILTER_VALIDATE_URL) || ($parts['scheme'] ?? null) !== 'https'
            || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['fragment']) || isset($parts['query'])
            || preg_match('/[\\\\\x00-\x20\x7f]/', $url)
        ) {
            throw new FlowException('Invalid OIDC HTTPS URL.');
        }

        return strtolower($parts['host']) . ':' . ($parts['port'] ?? 443);
    }
}
