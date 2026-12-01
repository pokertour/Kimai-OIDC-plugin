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
        // Links are issuer-scoped and use the database ID so username reuse cannot inherit a link.
        $id = $config['links'][$claims['iss']][$claims['sub']] ?? null;
        $user = is_int($id) && $id > 0 ? $this->users->find($id) : null;
        if (!$user instanceof User || !$user->isEnabled()) {
            throw new \UnexpectedValueException('OIDC account is unavailable.');
        }

        foreach ($config['claim_requirements'] as $name => $expected) {
            if (!array_key_exists($name, $claims) || $claims[$name] !== $expected) {
                throw new \UnexpectedValueException('OIDC claim requirement was not met.');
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
                throw new \UnexpectedValueException('OIDC role requirement was not met.');
            }
        }

        return $user;
    }
}
