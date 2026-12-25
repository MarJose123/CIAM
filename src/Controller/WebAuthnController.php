<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\IdentityAuditLogger;
use App\Identity\WebAuthnService;
use App\Repository\LocalAccountRepository;
use App\Security\PendingMfaSession;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class WebAuthnController extends AbstractController
{
    private const MAX_BODY_BYTES = 16384;

    public function __construct(
        private readonly WebAuthnService $webAuthn,
        private readonly AccountReauthenticationService $reauthentication,
        private readonly LocalAccountRepository $accounts,
        private readonly PendingMfaSession $pendingMfa,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly IdentityAuditLogger $audit,
        #[Autowire(service: 'limiter.identity_mfa')]
        private readonly RateLimiterFactoryInterface $mfaLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    #[Route('/account/security/webauthn/options', name: 'account_webauthn_options', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function registrationOptions(Request $request, #[CurrentUser] LocalAccount $account): JsonResponse
    {
        $payload = $this->jsonPayload($request);
        if (
            !$this->hasValidCsrfToken($request, 'account_webauthn')
            || $payload === null
            || !$this->consumeLimits($account, $request, 'webauthn-registration')
            || !$this->canRegisterWebAuthn($account, $payload, $request)
        ) {
            return $this->jsonError('We could not verify your request.', Response::HTTP_FORBIDDEN);
        }

        try {
            return $this->json($this->webAuthn->registrationOptions($account));
        } catch (\InvalidArgumentException) {
            return $this->jsonError('Passkey setup is not available.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }
    }

    #[Route('/account/security/webauthn/finish', name: 'account_webauthn_finish', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function finishRegistration(Request $request, #[CurrentUser] LocalAccount $account): JsonResponse
    {
        $payload = $this->jsonPayload($request);
        if (
            !$this->hasValidCsrfToken($request, 'account_webauthn')
            || $payload === null
            || !$this->consumeLimits($account, $request, 'webauthn-registration')
            || ($account->getPassword() === null && !$this->reauthentication->hasFreshSensitiveStepUp($account, $request->getSession()))
        ) {
            return $this->jsonError('We could not verify your request.', Response::HTTP_FORBIDDEN);
        }

        $credential = $payload['credential'] ?? null;
        $label = $payload['label'] ?? null;
        if (!is_array($credential) || !is_string($label)) {
            return $this->jsonError('Passkey setup could not be completed.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $credentialJson = json_encode($credential, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return $this->jsonError('Passkey setup could not be completed.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (!$this->webAuthn->finishRegistration($account, $credentialJson, $label)) {
            $this->audit->record('account.webauthn_authentication_failed', $account);

            return $this->jsonError('Passkey setup could not be completed. Start again and retry.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->audit->record('account.webauthn_credential_added', $account);

        return $this->json(['ok' => true]);
    }

    #[Route('/signin/mfa/webauthn/options', name: 'browser_identity_webauthn_mfa_options', methods: ['POST'])]
    public function authenticationOptions(Request $request): JsonResponse
    {
        if (!$this->hasValidCsrfToken($request, 'mfa_challenge')) {
            return $this->jsonError('Your sign-in attempt expired. Please sign in again.', Response::HTTP_FORBIDDEN);
        }

        $accountId = $this->pendingMfa->accountId($request->getSession());
        if ($accountId === null) {
            return $this->jsonError('Your sign-in attempt expired. Please sign in again.', Response::HTTP_UNAUTHORIZED);
        }

        $account = $this->accounts->find($accountId);
        if (
            !$account instanceof LocalAccount
            || !$account->isActive()
            || !$this->pendingMfa->matchesSecurityVersion($request->getSession(), $account->getSecurityVersion())
            || !$this->webAuthn->hasCredentials($account)
            || !$this->consumeLimits($account, $request, 'webauthn-mfa')
        ) {
            return $this->jsonError('Your sign-in attempt expired. Please sign in again.', Response::HTTP_UNAUTHORIZED);
        }

        try {
            return $this->json($this->webAuthn->authenticationOptions($account));
        } catch (\InvalidArgumentException) {
            return $this->jsonError('Passkey sign-in is not available.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }
    }

    #[Route('/signin/mfa/webauthn/verify', name: 'browser_identity_webauthn_mfa_verify', methods: ['POST'])]
    public function verifyMfa(): JsonResponse
    {
        return $this->jsonError('Your sign-in attempt expired. Please sign in again.', Response::HTTP_UNAUTHORIZED);
    }

    /** @return array<string, mixed>|null */
    private function jsonPayload(Request $request): ?array
    {
        $content = $request->getContent();
        if (
            strlen($content) > self::MAX_BODY_BYTES
            || !str_starts_with(strtolower($request->headers->get('Content-Type') ?? ''), 'application/json')
        ) {
            return null;
        }

        try {
            $payload = json_decode($content, false, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return $payload instanceof \stdClass ? get_object_vars($payload) : null;
    }

    private function hasValidCsrfToken(Request $request, string $tokenId): bool
    {
        $token = $request->headers->get('X-CSRF-Token');

        return is_string($token)
            && strlen($token) <= 256
            && $this->csrfTokens->isTokenValid(new CsrfToken($tokenId, $token));
    }

    private function consumeLimits(LocalAccount $account, Request $request, string $purpose): bool
    {
        $accountId = $account->getId();
        if ($accountId === null) {
            return false;
        }

        return $this->mfaLimiter->create('webauthn:'.$purpose.':'.$accountId)->consume()->isAccepted()
            && $this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted();
    }

    /** @param array<string, mixed> $payload */
    private function canRegisterWebAuthn(LocalAccount $account, array $payload, Request $request): bool
    {
        if ($this->reauthentication->supportsPasswordStepUp($account)) {
            $password = $payload['current_password'] ?? null;

            return is_string($password)
                && strlen($password) <= AccountReauthenticationService::MAX_PASSWORD_LENGTH
                && $this->reauthentication->completePasswordStepUp($account, $password, $request->getSession());
        }

        return $account->getPassword() === null
            && !array_key_exists('current_password', $payload)
            && $this->reauthentication->hasFreshSensitiveStepUp($account, $request->getSession());
    }

    private function jsonError(string $message, int $status): JsonResponse
    {
        $response = $this->json(['error' => $message], $status);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}
