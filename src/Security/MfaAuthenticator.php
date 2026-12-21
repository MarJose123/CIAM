<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Identity\TotpMfaService;
use App\Repository\LocalAccountRepository;
use App\Security\Exception\PendingMfaExpiredException;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Util\TargetPathTrait;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final class MfaAuthenticator extends AbstractAuthenticator
{
    use TargetPathTrait;

    public function __construct(
        private readonly LocalAccountRepository $accounts,
        private readonly PendingMfaSession $pendingMfa,
        private readonly TotpMfaService $mfa,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly UrlGeneratorInterface $urls,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $request->isMethod('POST') && $request->attributes->get('_route') === 'browser_identity_mfa';
    }

    public function authenticate(Request $request): Passport
    {
        $session = $request->getSession();
        $accountId = $this->pendingMfa->accountId($session);

        if ($accountId === null) {
            throw new PendingMfaExpiredException();
        }

        $csrfToken = $request->request->get('_csrf_token');

        if (!is_string($csrfToken) || !$this->csrfTokens->isTokenValid(new CsrfToken('mfa_challenge', $csrfToken))) {
            throw new InvalidCsrfTokenException('Invalid CSRF token.');
        }

        $account = $this->accounts->find($accountId);

        if (!$account instanceof LocalAccount || !$account->isActive() || !$account->isTotpEnabled()) {
            throw new PendingMfaExpiredException();
        }

        if (!$this->pendingMfa->matchesSecurityVersion($session, $account->getSecurityVersion())) {
            throw new PendingMfaExpiredException();
        }

        $code = $request->request->get('code');

        if (!is_string($code) || strlen($code) > 32 || !$this->mfa->verifyChallenge($account, $code)) {
            throw new BadCredentialsException('Invalid authentication code.');
        }

        return new SelfValidatingPassport(new UserBadge(
            $account->getUserIdentifier(),
            static fn (string $identifier): LocalAccount => $account,
        ));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $this->pendingMfa->clear($request->getSession());
        $session = $request->getSession();
        $targetPath = $this->getTargetPath($session, $firewallName);
        $this->removeTargetPath($session, $firewallName);

        return new RedirectResponse(SafeRedirectPath::resolve(
            $targetPath,
            $this->urls->generate('browser_identity_home'),
        ));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        if ($exception instanceof PendingMfaExpiredException) {
            $this->pendingMfa->clear($request->getSession());
            $this->addFlash($request, 'Your sign-in attempt expired. Please sign in again.');

            return new RedirectResponse($this->urls->generate('browser_identity_signin'));
        }

        $this->addFlash($request, 'We could not verify your sign-in. Check the code and try again.');

        return new RedirectResponse($this->urls->generate('browser_identity_mfa'));
    }

    private function addFlash(Request $request, string $message): void
    {
        $session = $request->getSession();

        if (!$session instanceof FlashBagAwareSessionInterface) {
            throw new \LogicException('The session does not support flash messages.');
        }

        $session->getFlashBag()->add('error', $message);
    }
}