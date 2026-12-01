<?php

declare(strict_types=1);

namespace KimaiPlugin\OidcBundle\Controller;

use KimaiPlugin\OidcBundle\Oidc\Client;
use KimaiPlugin\OidcBundle\Oidc\FlowException;
use KimaiPlugin\OidcBundle\Oidc\Settings;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;

final class OidcController
{
    public function __construct(
        private readonly Settings $settings,
        private readonly Client $client,
        private readonly UrlGeneratorInterface $urls,
        private readonly LoggerInterface $logger,
    ) {
    }

    public function start(Request $request): Response
    {
        $this->requireEnabled();
        try {
            $target = $this->client->begin($request);
        } catch (FlowException | \JsonException | ExceptionInterface $error) {
            $this->logger->warning('Kimai OIDC start failed.', [
                'reason' => match (true) {
                    $error instanceof FlowException => $error->getMessage(),
                    $error instanceof \JsonException => 'Invalid JSON configuration or ID token.',
                    default => 'Provider HTTP request or response failed.',
                },
            ]);
            $target = $this->urls->generate('kimai_oidc_failed');
        }

        return new RedirectResponse($target, 303, [
            'Cache-Control' => 'no-store',
            'Referrer-Policy' => 'no-referrer',
        ]);
    }

    public function callback(): Response
    {
        throw new NotFoundHttpException();
    }

    public function failed(): Response
    {
        $this->requireEnabled();
        $login = htmlspecialchars($this->urls->generate('login'), ENT_QUOTES, 'UTF-8');

        return new Response(
            '<!doctype html><html lang="en"><meta charset="utf-8"><title>OpenID Connect sign-in failed</title>'
            . '<h1>OpenID Connect sign-in failed</h1><p><a href="' . $login . '">Back to login</a></p></html>',
            401,
            ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer'],
        );
    }

    public function script(): Response
    {
        $this->requireEnabled();

        return new Response(file_get_contents(__DIR__ . '/../Resources/public/login.js'), 200, [
            'Content-Type' => 'text/javascript; charset=UTF-8',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-cache',
        ]);
    }

    private function requireEnabled(): void
    {
        if (!$this->settings->enabled) {
            throw new NotFoundHttpException();
        }
    }
}
