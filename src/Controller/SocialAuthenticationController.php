<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Identity\SocialAuthenticationFlow;
use App\Identity\SocialProvider;
use App\Identity\SocialProviderConfiguration;
use KnpU\OAuth2ClientBundle\Client\ClientRegistry;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class SocialAuthenticationController extends AbstractController
{
    public function __construct(
        private readonly ClientRegistry $clients,
        private readonly SocialProviderConfiguration $providers,
        private readonly SocialAuthenticationFlow $flows,
        private readonly CsrfTokenManagerInterface $csrfTokens,
    ) {
    }

    #[Route('/login/social/{provider}', name: 'browser_identity_social_login_start', methods: ['POST'], requirements: ['provider' => 'google|facebook|github|microsoft'])]
    public function startLogin(Request $request, string $provider): Response
    {
        $socialProvider = $this->provider($provider);
        $this->assertConfigured($socialProvider);

        if ($this->getUser() instanceof LocalAccount) {
            return $this->redirectToRoute('browser_identity_account');
        }

        $this->assertCsrfToken($request, 'social_login_'.$socialProvider->value);

        return $this->begin($request, $socialProvider, null);
    }

    #[Route('/account/social/{provider}', name: 'browser_identity_social_link_start', methods: ['POST'], requirements: ['provider' => 'google|facebook|github|microsoft'])]
    #[IsGranted('ROLE_USER')]
    public function startLink(
        Request $request,
        string $provider,
        #[CurrentUser] LocalAccount $account,
    ): Response {
        $socialProvider = $this->provider($provider);
        $this->assertConfigured($socialProvider);

        if (!$account->isActive() || $account->getId() === null) {
            throw $this->createAccessDeniedException();
        }

        $this->assertCsrfToken($request, 'social_link_'.$socialProvider->value);

        return $this->begin($request, $socialProvider, $account->getId());
    }

    #[Route('/login/social/{provider}/callback', name: 'browser_identity_social_callback', methods: ['GET'], requirements: ['provider' => 'google|facebook|github|microsoft'])]
    public function callback(string $provider): Response
    {
        $this->assertConfigured($this->provider($provider));

        return new Response('Social authentication could not be completed.', Response::HTTP_BAD_REQUEST);
    }


    private function begin(Request $request, SocialProvider $provider, ?int $accountId): Response
    {
        $client = $this->clients->getClient($provider->value);
        $response = $client->redirect([], []);
        $state = $client->getOAuth2Provider()->getState();

        $this->flows->begin($request->getSession(), $provider, $state, $accountId);

        return $response;
    }

    private function provider(string $provider): SocialProvider
    {
        $socialProvider = SocialProvider::tryFrom($provider);

        if ($socialProvider === null) {
            throw $this->createNotFoundException();
        }

        return $socialProvider;
    }

    private function assertConfigured(SocialProvider $provider): void
    {
        if (!$this->providers->isConfigured($provider)) {
            throw $this->createNotFoundException();
        }
    }

    private function assertCsrfToken(Request $request, string $tokenId): void
    {
        $token = $request->request->get('_csrf_token');

        if (!is_string($token) || !$this->csrfTokens->isTokenValid(new CsrfToken($tokenId, $token))) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }
    }
}