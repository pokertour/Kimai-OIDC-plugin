<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Security;

use KimaiPlugin\OidcBundle\Oidc\AccountPolicy;
use KimaiPlugin\OidcBundle\Oidc\Client;
use KimaiPlugin\OidcBundle\Oidc\FlowException;
use KimaiPlugin\OidcBundle\Oidc\Settings;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;

final class OidcAuthenticator extends AbstractAuthenticator implements InteractiveAuthenticatorInterface
{
    public function __construct(
        private readonly Settings $settings,
        private readonly Client $client,
        private readonly AccountPolicy $accounts,
        private readonly UrlGeneratorInterface $urls,
        private readonly LoggerInterface $logger,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $this->settings->enabled && $request->isMethod('GET')
            && $request->attributes->get('_route') === 'kimai_oidc_callback';
    }

    public function isInteractive(): bool
    {
        return true;
    }

    public function authenticate(Request $request): Passport
    {
        try {
            $user = $this->accounts->resolve($this->client->complete($request));
        } catch (FlowException | \JsonException | ExceptionInterface $error) {
            $this->logger->warning('Kimai OIDC callback failed.', [
                'reason' => match (true) {
                    $error instanceof FlowException => $error->getMessage(),
                    $error instanceof \JsonException => 'Invalid JSON configuration or ID token.',
                    default => 'Provider HTTP request or response failed.',
                },
            ]);
            throw new AuthenticationException('OpenID Connect sign-in failed.');
        }

        return new SelfValidatingPassport(new UserBadge($user->getUserIdentifier(), static fn () => $user));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        return $this->redirect('homepage');
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return $this->redirect('kimai_oidc_failed');
    }

    private function redirect(string $route): RedirectResponse
    {
        return new RedirectResponse($this->urls->generate($route), 303, [
            'Cache-Control' => 'no-store',
            'Referrer-Policy' => 'no-referrer',
        ]);
    }
}
