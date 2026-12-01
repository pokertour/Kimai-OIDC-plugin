<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Oidc;

use App\Entity\User;
use App\Repository\UserRepository;

final class AccountPolicy
{
    public function __construct(
        private readonly Settings $settings,
        private readonly UserRepository $users,
    ) {
    }

    public function resolve(array $claims): User
    {
        $config = $this->settings->get();
        // A manual link takes precedence, even if its account is unavailable.
        $links = $config['links'][$claims['iss']] ?? [];
        if (array_key_exists($claims['sub'], $links)) {
            $id = $links[$claims['sub']];
            $user = is_int($id) && $id > 0 ? $this->users->find($id) : null;
        } else {
            $user = $config['link_by_verified_email'] ? $this->findByVerifiedEmail($claims, $links) : null;
        }

        if (!$user instanceof User || !$user->isEnabled()) {
            throw new FlowException('OIDC account is unavailable.');
        }

        foreach ($config['claim_requirements'] as $name => $expected) {
            if (!array_key_exists($name, $claims) || $claims[$name] !== $expected) {
                throw new FlowException('OIDC claim requirement was not met.');
            }
        }

        if ($config['role_map'] !== []) {
            $claim = $claims[$config['role_claim']] ?? [];
            $values = is_string($claim) ? [$claim] : $claim;
            $allowed = [];
            foreach (is_array($values) && array_is_list($values) ? $values : [] as $value) {
                $roles = is_string($value) ? ($config['role_map'][$value] ?? []) : [];
                if (is_array($roles)) {
                    $allowed = array_merge($allowed, $roles);
                }
            }

            // Reject a login when any existing local role exceeds the external grant.
            $required = array_diff($user->getRoles(), ['ROLE_USER']);
            if ($allowed === [] || array_diff($required, $allowed) !== []) {
                throw new FlowException('OIDC role requirement was not met.');
            }
        }

        return $user;
    }

    private function findByVerifiedEmail(array $claims, array $links): User
    {
        $email = $claims['email'] ?? null;
        if (!is_string($email) || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new FlowException('ID token is missing a valid email address.');
        }
        if (($claims['email_verified'] ?? null) !== true) {
            throw new FlowException('ID token email is not verified.');
        }

        $matches = $this->users->findBy(['email' => $email], null, 2);
        $user = $matches[0] ?? null;
        // Check the exact address after lookup because database collation rules can be broader.
        if (count($matches) !== 1 || !$user instanceof User || $user->getEmail() !== $email
            || in_array($user->getId(), $links, true)
        ) {
            throw new FlowException('No unique eligible Kimai account matches the verified email.');
        }

        return $user;
    }
}
