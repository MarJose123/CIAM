<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Identity\LocalCredentialAuthenticator;
use App\Security\Exception\MfaRequiredException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractLoginFormAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\SecurityRequestAttributes;
use Symfony\Component\Security\Http\Util\TargetPathTrait;

final class LocalAccountAuthenticator extends AbstractLoginFormAuthenticator
{
    use TargetPathTrait;

    public function __construct(
        private readonly LocalCredentialAuthenticator $credentials,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly PendingMfaSession $pendingMfa,
        private readonly UrlGeneratorInterface $urls,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    public function authenticate(Request $request): SelfValidatingPassport
    {
        $session = $request->getSession();

        $email = $request->request->get('email');
        $password = $request->request->get('password');
        $csrfToken = $request->request->get('_csrf_token');

        if (!is_string($email) || !is_string($password) || !is_string($csrfToken)) {
            throw new BadCredentialsException('Invalid credentials.');
        }

        if (strlen($email) > 254 || strlen($password) > 1024) {
            throw new BadCredentialsException('Invalid credentials.');
        }

        if (!$this->csrfTokens->isTokenValid(new CsrfToken('authenticate', $csrfToken))) {
            throw new InvalidCsrfTokenException('Invalid CSRF token.');
        }

        $this->pendingMfa->clear($session);
        $email = trim($email);
        $session->set(SecurityRequestAttributes::LAST_USERNAME, $email);

        if (!$this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()) {
            throw new BadCredentialsException('Invalid credentials.');
        }

        $authentication = $this->credentials->authenticate($email, $password, $request->getClientIp());

        if ($authentication === null) {
            throw new BadCredentialsException('Invalid credentials.');
        }

        $account = $authentication->account;

        if ($authentication->requiresMfa) {
            $accountId = $account->getId();

            if ($accountId === null) {
                throw new BadCredentialsException('Invalid credentials.');
            }

            $this->pendingMfa->start($session, $accountId, $account->getSecurityVersion());
            throw new MfaRequiredException();
        }

        return new SelfValidatingPassport(new UserBadge(
            $account->getUserIdentifier(),
            static fn (string $identifier): LocalAccount => $account,
        ));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $this->pendingMfa->clear($request->getSession());

        return $this->redirectToTargetPath($request, $firewallName);
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        if ($exception instanceof MfaRequiredException) {
            return new RedirectResponse($this->urls->generate('browser_identity_mfa'));
        }

        return parent::onAuthenticationFailure($request, $exception);
    }

    protected function getLoginUrl(Request $request): string
    {
        return $this->urls->generate('browser_identity_signin');
    }

    private function redirectToTargetPath(Request $request, string $firewallName): RedirectResponse
    {
        $session = $request->getSession();
        $targetPath = $this->getTargetPath($session, $firewallName);
        $this->removeTargetPath($session, $firewallName);

        return new RedirectResponse(SafeRedirectPath::resolve(
            $targetPath,
            $this->urls->generate('browser_identity_home'),
        ));
    }
}
