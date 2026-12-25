<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\WebAuthnAuthentication;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Twig\Environment;

final readonly class AccountReauthenticationController
{
    private const CSRF_TOKEN_ID = 'account_reauthentication';
    private const MAX_WEBAUTHN_BODY_BYTES = 16384;

    public function __construct(
        private AccountReauthenticationService $reauthentication,
        private WebAuthnAuthentication $webAuthn,
        private CsrfTokenManagerInterface $csrfTokens,
        private Environment $twig,
        private UrlGeneratorInterface $urls,
        #[Autowire(service: 'limiter.identity_mfa')]
        private RateLimiterFactoryInterface $mfaLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    #[Route('/account/reauthenticate', name: 'account_reauthentication', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function challenge(#[CurrentUser] LocalAccount $account, Request $request): Response
    {
        $session = $request->getSession();
        $required = !$this->reauthentication->isFresh($account, $session)
            || !$this->reauthentication->hasExplicitSensitiveStepUp($account, $session);
        $available = $this->reauthentication->supportsPasswordStepUp($account)
            || $this->reauthentication->supportsWebAuthnStepUp($account);
        $unavailable = !$available;

        return $this->challengeResponse(
            $account,
            $unavailable ? 'unavailable' : ($required ? 'required' : 'fresh'),
            $unavailable ? Response::HTTP_SERVICE_UNAVAILABLE : Response::HTTP_OK,
            $unavailable ? 'Fresh authentication is unavailable. Sign out and use a supported sign-in method.' : null,
        );
    }

    #[Route('/account/reauthenticate', name: 'account_reauthentication_submit', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function submit(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request)) {
            return $this->challengeResponse(
                $account,
                'invalid_request',
                Response::HTTP_FORBIDDEN,
                'Your request could not be verified. Reload the page and try again.',
            );
        }

        if (!$this->reauthentication->supportsPasswordStepUp($account)) {
            return $this->challengeResponse(
                $account,
                'unavailable',
                Response::HTTP_SERVICE_UNAVAILABLE,
                'Fresh authentication is unavailable. Sign out and use a supported sign-in method.',
            );
        }

        $accountId = $account->getId();
        if ($accountId === null) {
            return $this->challengeResponse(
                $account,
                'unavailable',
                Response::HTTP_SERVICE_UNAVAILABLE,
                'Fresh authentication is unavailable. Sign out and use a supported sign-in method.',
            );
        }

        $accountLimit = $this->mfaLimiter->create((string) $accountId)->consume();
        $ipLimit = $this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume();
        if (!$accountLimit->isAccepted() || !$ipLimit->isAccepted()) {
            return $this->challengeResponse(
                $account,
                'rate_limited',
                Response::HTTP_TOO_MANY_REQUESTS,
                'Too many attempts. Please wait before trying again.',
            );
        }

        $session = $request->getSession();
        $explicitStepUp = $session->get(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY) === true;
        $password = $request->request->get('password');
        if (
            !is_string($password)
            || $password === ''
            || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || !$this->reauthentication->completePasswordStepUp($account, $password, $session, $explicitStepUp)
        ) {
            return $this->challengeResponse(
                $account,
                'invalid_credentials',
                Response::HTTP_UNPROCESSABLE_ENTITY,
                'The password could not be verified. Please try again.',
            );
        }

        $session->remove(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY);
        $targetPath = $session->get(AccountReauthenticationService::RETURN_PATH_KEY);
        $session->remove(AccountReauthenticationService::RETURN_PATH_KEY);

        return new RedirectResponse(
            $this->reauthentication->safeReturnPath(is_string($targetPath) ? $targetPath : null),
            Response::HTTP_SEE_OTHER,
            ['Cache-Control' => 'no-store, private'],
        );
    }

    #[Route('/account/reauthenticate/status', name: 'account_reauthentication_status', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function status(#[CurrentUser] LocalAccount $account, Request $request): JsonResponse
    {
        $fresh = $this->reauthentication->isFresh($account, $request->getSession());
        $available = $this->reauthentication->supportsPasswordStepUp($account)
            || $this->reauthentication->supportsWebAuthnStepUp($account);

        return $this->jsonResponse([
            'state' => !$fresh && !$available ? 'unavailable' : ($fresh ? 'fresh' : 'required'),
            'reauthentication_required' => !$fresh,
            'challenge_available' => $available,
            'idle_timeout_seconds' => AccountReauthenticationService::IDLE_TIMEOUT_SECONDS,
            'remaining_seconds' => $this->reauthentication->remainingIdleSeconds($account, $request->getSession()),
        ], !$fresh && !$available ? Response::HTTP_SERVICE_UNAVAILABLE : Response::HTTP_OK);
    }

    #[Route('/account/reauthenticate/activity', name: 'account_reauthentication_activity', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function activity(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request) || !$this->isSameOrigin($request)) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_FORBIDDEN);
        }

        if (!$this->reauthentication->recordActivity($account, $request->getSession())) {
            return $this->jsonResponse(['error' => 'reauthentication_required'], Response::HTTP_CONFLICT);
        }

        return new Response('', Response::HTTP_NO_CONTENT, ['Cache-Control' => 'no-store, private']);
    }

    #[Route('/account/reauthenticate/webauthn/options', name: 'account_reauthentication_webauthn_options', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function webAuthnOptions(Request $request, #[CurrentUser] LocalAccount $account): JsonResponse
    {
        if (
            !$this->hasValidCsrfToken($request)
            || !$this->isSameOrigin($request)
            || !$this->reauthentication->supportsWebAuthnStepUp($account)
        ) {
            return $this->jsonResponse(['error' => 'Your request could not be verified.'], Response::HTTP_FORBIDDEN);
        }

        if (!$this->consumeWebAuthnLimits($account, $request)) {
            return $this->jsonResponse(['error' => 'Too many attempts. Please wait before trying again.'], Response::HTTP_TOO_MANY_REQUESTS);
        }

        try {
            return $this->jsonResponse($this->webAuthn->authenticationOptions($account));
        } catch (\InvalidArgumentException) {
            return $this->jsonResponse(['error' => 'Passkey verification is not available.'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
    }

    #[Route('/account/reauthenticate/webauthn/verify', name: 'account_reauthentication_webauthn_verify', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function verifyWebAuthn(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        $content = $request->getContent();
        if (
            !$this->hasValidCsrfToken($request)
            || !$this->isSameOrigin($request)
            || strlen($content) > self::MAX_WEBAUTHN_BODY_BYTES
            || !str_starts_with(strtolower($request->headers->get('Content-Type') ?? ''), 'application/json')
            || !$this->reauthentication->supportsWebAuthnStepUp($account)
        ) {
            return $this->jsonResponse(['error' => 'Your request could not be verified.'], Response::HTTP_FORBIDDEN);
        }

        if (!$this->consumeWebAuthnLimits($account, $request)) {
            return $this->jsonResponse(['error' => 'Too many attempts. Please wait before trying again.'], Response::HTTP_TOO_MANY_REQUESTS);
        }

        $session = $request->getSession();
        $explicitStepUp = $session->get(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY) === true;
        if (!$this->reauthentication->completeWebAuthnStepUp($account, $content, $session, $explicitStepUp)) {
            return $this->jsonResponse(['error' => 'Passkey verification failed. Please try again.'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $session->remove(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY);
        $targetPath = $session->get(AccountReauthenticationService::RETURN_PATH_KEY);
        $session->remove(AccountReauthenticationService::RETURN_PATH_KEY);

        return new RedirectResponse(
            $this->reauthentication->safeReturnPath(is_string($targetPath) ? $targetPath : null),
            Response::HTTP_SEE_OTHER,
            ['Cache-Control' => 'no-store, private'],
        );
    }

    /** @param array<string, mixed> $payload */
    private function jsonResponse(array $payload, int $status = Response::HTTP_OK): JsonResponse
    {
        return new JsonResponse($payload, $status, ['Cache-Control' => 'no-store, private']);
    }

    private function challengeResponse(
        LocalAccount $account,
        string $state,
        int $status,
        ?string $errorMessage = null,
    ): Response {
        return new Response($this->twig->render('identity/account/reauthenticate.html.twig', [
            'state' => $state,
            'password_step_up_available' => $this->reauthentication->supportsPasswordStepUp($account),
            'webauthn_step_up_available' => $this->reauthentication->supportsWebAuthnStepUp($account),
            'challenge_available' => $this->reauthentication->supportsPasswordStepUp($account)
                || $this->reauthentication->supportsWebAuthnStepUp($account),
            'csrf_token' => $this->csrfTokens->getToken(self::CSRF_TOKEN_ID)->getValue(),
            'idle_timeout_seconds' => AccountReauthenticationService::IDLE_TIMEOUT_SECONDS,
            'error_message' => $errorMessage,
            'logout_path' => $this->urls->generate('browser_identity_logout'),
            'logout_csrf_token' => $this->csrfTokens->getToken('logout')->getValue(),
        ]), $status, ['Cache-Control' => 'no-store, private']);
    }

    private function hasValidCsrfToken(Request $request): bool
    {
        $token = $request->headers->get('X-CSRF-Token') ?? $request->request->get('_csrf_token');

        return is_string($token)
            && strlen($token) <= 256
            && $this->csrfTokens->isTokenValid(new CsrfToken(self::CSRF_TOKEN_ID, $token));
    }

    private function isSameOrigin(Request $request): bool
    {
        $origin = $request->headers->get('Origin');
        if ($origin !== null && rtrim($origin, '/') !== $request->getSchemeAndHttpHost()) {
            return false;
        }

        $fetchSite = $request->headers->get('Sec-Fetch-Site');

        return $fetchSite === null || $fetchSite === 'same-origin';
    }

    private function consumeWebAuthnLimits(LocalAccount $account, Request $request): bool
    {
        $accountId = $account->getId();
        if ($accountId === null) {
            return false;
        }

        return $this->mfaLimiter->create('webauthn:reauthenticate:'.$accountId)->consume()->isAccepted()
            && $this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted();
    }
}
