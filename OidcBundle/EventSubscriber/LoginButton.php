<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\EventSubscriber;

use App\Event\ThemeEvent;
use KimaiPlugin\OidcBundle\Oidc\Settings;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final class LoginButton
{
    public function __construct(
        private readonly Settings $settings,
        private readonly RequestStack $requests,
        private readonly UrlGeneratorInterface $urls,
    ) {
    }

    public function addScript(ThemeEvent $event): void
    {
        if (!$this->settings->enabled || $this->requests->getCurrentRequest()?->attributes->get('_route') !== 'login'
            || $event->getUser() !== null
        ) {
            return;
        }

        try {
            $settings = $this->settings->get();
        } catch (\UnexpectedValueException | \JsonException) {
            return;
        }

        $escape = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $event->addContent(sprintf(
            '<script defer src="%s" data-oidc-url="%s" data-oidc-label="%s" data-oidc-variant="%s"></script>',
            $escape($this->urls->generate('kimai_oidc_script')),
            $escape($this->urls->generate('kimai_oidc_start')),
            $escape($settings['button_label']),
            $escape($settings['button_variant']),
        ));
    }
}
