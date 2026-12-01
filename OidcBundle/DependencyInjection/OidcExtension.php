<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\DependencyInjection;

use App\Event\ThemeEvent;
use App\Repository\UserRepository;
use KimaiPlugin\OidcBundle\Controller\OidcController;
use KimaiPlugin\OidcBundle\EventSubscriber\LoginButton;
use KimaiPlugin\OidcBundle\Oidc\AccountPolicy;
use KimaiPlugin\OidcBundle\Oidc\Client;
use KimaiPlugin\OidcBundle\Oidc\IdToken;
use KimaiPlugin\OidcBundle\Oidc\Settings;
use KimaiPlugin\OidcBundle\Security\OidcAuthenticator;
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class OidcExtension extends Extension implements PrependExtensionInterface
{
    public function prepend(ContainerBuilder $container): void
    {
        $container->setParameter('env(KIMAI_OIDC_ENABLED)', '0');
        $container->setParameter('env(KIMAI_OIDC_CONFIG)', '{}');
        $container->setParameter('env(KIMAI_OIDC_CLIENT_SECRET)', '');

        $container->register(Settings::class)->setArguments([
            '%env(bool:KIMAI_OIDC_ENABLED)%',
            '%env(KIMAI_OIDC_CONFIG)%',
            '%env(KIMAI_OIDC_CLIENT_SECRET)%',
        ]);
        $container->register('kimai_oidc.http_client', HttpClientInterface::class)->setFactory([HttpClient::class, 'create']);
        $container->register('kimai_oidc.log_handler', StreamHandler::class)->setArguments([
            '%kernel.logs_dir%/oidc.log', Logger::WARNING, true, 0640, true,
        ]);
        $container->register('kimai_oidc.logger', Logger::class)->setArguments([
            'kimai_oidc', [new Reference('kimai_oidc.log_handler')],
        ]);
        $container->register(IdToken::class);
        $container->register(Client::class)->setArguments([
            new Reference(Settings::class),
            new Reference('kimai_oidc.http_client'),
            new Reference(IdToken::class),
        ]);
        $container->register(AccountPolicy::class)->setArguments([
            new Reference(Settings::class),
            new Reference(UserRepository::class),
        ]);
        $container->register(OidcAuthenticator::class)->setArguments([
            new Reference(Settings::class),
            new Reference(Client::class),
            new Reference(AccountPolicy::class),
            new Reference('router'),
            new Reference('kimai_oidc.logger'),
        ]);
        $container->register(OidcController::class)->setPublic(true)->setArguments([
            new Reference(Settings::class),
            new Reference(Client::class),
            new Reference('router'),
            new Reference('kimai_oidc.logger'),
            new Reference('twig'),
        ]);
        $container->register(LoginButton::class)->setArguments([
            new Reference(Settings::class),
            new Reference('request_stack'),
            new Reference('router'),
        ])->addTag('kernel.event_listener', ['event' => ThemeEvent::JAVASCRIPT, 'method' => 'addScript']);

        // Append after Kimai's config so Symfony keeps the original firewall and authenticator order.
        $container->loadFromExtension('security', [
            'firewalls' => [
                'secured_area' => [
                    'custom_authenticators' => [OidcAuthenticator::class],
                ],
            ],
        ]);
    }

    public function load(array $configs, ContainerBuilder $container): void
    {
    }
}
