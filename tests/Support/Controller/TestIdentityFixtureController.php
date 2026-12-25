<?php

declare(strict_types=1);

namespace App\Tests\Support\Controller;

use App\Identity\AccountState;
use App\Identity\IdentityTokenManager;
use App\Identity\OrganizationAuthorizationService;
use App\Identity\TokenPurpose;
use App\Repository\LocalAccountRepository;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final readonly class TestIdentityFixtureController
{
    private const CSRF_TOKEN_ID = 'browser_test_clock';

    public function __construct(
        private ClockInterface $clock,
        private CsrfTokenManagerInterface $csrfTokens,
        private IdentityTokenManager $identityTokens,
        private LocalAccountRepository $accounts,
        private OrganizationAuthorizationService $organizationAuthorization,
        private EntityManagerInterface $entityManager,
    ) {
    }

    #[Route('/_test/identity/verification-token', name: 'test_identity_verification_token', methods: ['POST'], env: 'test')]
    #[IsGranted('ROLE_USER')]
    public function issueVerificationToken(Request $request): JsonResponse
    {
        $this->organizationAuthorization->currentOwner();

        if (!$this->isSameOrigin($request)) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_FORBIDDEN);
        }

        $payload = $request->getPayload()->all();

        $csrfToken = $payload['_csrf_token'] ?? null;
        if (
            !is_string($csrfToken)
            || strlen($csrfToken) > 256
            || !$this->csrfTokens->isTokenValid(new CsrfToken(self::CSRF_TOKEN_ID, $csrfToken))
        ) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_FORBIDDEN);
        }

        $email = $payload['email'] ?? null;
        if (!is_string($email)) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (strlen($email) > 254) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $email = strtolower(trim($email));
        if ($email === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $account = $this->accounts->findByEmail($email);
        if (
            $account === null
            || $account->getState() !== AccountState::PendingVerification
            || $account->getPassword() === null
            || trim($account->getFamilyName() ?? '') === ''
            || $account->getOrganizationOrNull() !== null
        ) {
            return $this->jsonResponse(['error' => 'verification_token_unavailable'], Response::HTTP_NOT_FOUND);
        }

        $now = $this->clock->now();
        $token = $this->entityManager->wrapInTransaction(function () use ($account, $now): string {
            $this->identityTokens->revokeOutstandingForAccount($account, TokenPurpose::EmailVerification, $now);

            return $this->identityTokens->issue(
                $account,
                TokenPurpose::EmailVerification,
                $now->add(new \DateInterval('PT1H')),
                $now,
            );
        });

        return $this->jsonResponse(['token' => $token]);
    }

    private function isSameOrigin(Request $request): bool
    {
        if ($request->headers->get('Origin') !== $request->getSchemeAndHttpHost()) {
            return false;
        }

        $fetchSite = $request->headers->get('Sec-Fetch-Site');

        return $fetchSite === null || $fetchSite === 'same-origin';
    }

    /** @param array<string, string> $payload */
    private function jsonResponse(array $payload, int $status = Response::HTTP_OK): JsonResponse
    {
        return new JsonResponse($payload, $status, ['Cache-Control' => 'no-store, private']);
    }
}
