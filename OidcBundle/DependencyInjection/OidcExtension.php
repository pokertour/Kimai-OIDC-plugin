<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\DependencyInjection;

use KimaiPlugin\OidcBundle\Security\InertAuthenticator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;

final class OidcExtension extends Extension implements PrependExtensionInterface
{
    public function prepend(ContainerBuilder $container): void
    {
        $container->register(InertAuthenticator::class);
        // Append after Kimai's config so Symfony keeps the original firewall and authenticator order.
        $container->loadFromExtension('security', [
            'firewalls' => [
                'secured_area' => [
                    'custom_authenticators' => [InertAuthenticator::class],
                ],
            ],
        ]);
    }

    public function load(array $configs, ContainerBuilder $container): void
    {
    }
}
