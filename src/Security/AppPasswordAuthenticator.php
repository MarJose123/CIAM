<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Identity\AccountAppPasswordService;
use App\Identity\IdentityAuditLogger;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

final class AppPasswordAuthenticator extends AbstractAuthenticator
{
    public function __construct(
        private readonly AccountAppPasswordService $passwords,
        private readonly IdentityAuditLogger $audit,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $request->isMethod('GET') && $request->attributes->get('_route') === 'identity_me';
    }

    public function authenticate(Request $request): SelfValidatingPassport
    {
        if (!$this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()) {
            $this->audit->record('account.app_password_authentication_failed');

            throw new BadCredentialsException('Invalid credentials.');
        }

        if (!$request->isSecure()) {
            $this->audit->record('account.app_password_authentication_failed');

            throw new BadCredentialsException('Invalid credentials.');
        }

        $authorization = $request->headers->get('Authorization');
        if (
            !is_string($authorization)
            || strlen($authorization) > 300
            || preg_match('/\ABearer\s+([^\s]+)\z/iD', $authorization, $matches) !== 1
        ) {
            $this->audit->record('account.app_password_authentication_failed');

            throw new BadCredentialsException('Invalid credentials.');
        }

        $account = $this->passwords->authenticate($matches[1]);
        if (!$account instanceof LocalAccount) {
            $this->audit->record('account.app_password_authentication_failed');

            throw new BadCredentialsException('Invalid credentials.');
        }

        return new SelfValidatingPassport(new UserBadge(
            $account->getUserIdentifier(),
            static fn (string $identifier): LocalAccount => $account,
        ));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return new JsonResponse(
            ['error' => 'unauthorized'],
            Response::HTTP_UNAUTHORIZED,
            ['WWW-Authenticate' => 'Bearer realm="identity-profile"'],
        );
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return new JsonResponse(
            ['error' => 'unauthorized'],
            Response::HTTP_UNAUTHORIZED,
            ['WWW-Authenticate' => 'Bearer realm="identity-profile"'],
        );
    }
}
