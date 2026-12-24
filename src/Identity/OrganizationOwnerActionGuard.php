<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

final readonly class OrganizationOwnerActionGuard
{
    public function __construct(
        private AccountReauthenticationService $reauthentication,
        private CsrfTokenManagerInterface $csrfTokens,
        #[Autowire(service: 'limiter.identity_owner_lifecycle')]
        private RateLimiterFactoryInterface $ownerLimiter,
        #[Autowire(service: 'limiter.identity_owner_lifecycle_ip')]
        private RateLimiterFactoryInterface $ownerIpLimiter,
    ) {
    }

    public function check(Request $request, LocalAccount $actor, string $csrfTokenId, string $purpose): int
    {
        $csrfToken = $request->request->get('_csrf_token');
        if (!is_string($csrfToken)
            || strlen($csrfToken) > 256
            || !$this->csrfTokens->isTokenValid(new CsrfToken($csrfTokenId, $csrfToken))
        ) {
            return Response::HTTP_FORBIDDEN;
        }

        $actorId = $actor->getId();
        if ($actorId === null
            || !$this->ownerLimiter->create('owner:'.$purpose.':'.$actorId)->consume()->isAccepted()
            || !$this->ownerIpLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()
        ) {
            return Response::HTTP_TOO_MANY_REQUESTS;
        }

        if (!$this->reauthentication->hasExplicitSensitiveStepUp($actor, $request->getSession())) {
            $password = $request->request->get('current_password');
            if (!is_string($password)
                || $password === ''
                || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
                || !$this->reauthentication->completePasswordStepUp($actor, $password, $request->getSession())
            ) {
                return Response::HTTP_UNPROCESSABLE_ENTITY;
            }
        }

        return Response::HTTP_OK;
    }
}
