<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Identity\IdentityAuditLogger;
use App\Identity\TotpMfaService;
use App\Identity\WebAuthnAuthentication;
use App\Repository\LocalAccountRepository;
use App\Security\Exception\PendingMfaExpiredException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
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

final class MfaAuthenticator extends AbstractAuthenticator
{
    use TargetPathTrait;
    private const SUCCESS_AUDIT_EVENT_ATTRIBUTE = '_identity_mfa_success_audit_event';

    public function __construct(
        private readonly LocalAccountRepository $accounts,
        private readonly PendingMfaSession $pendingMfa,
        private readonly TotpMfaService $mfa,
        private readonly WebAuthnAuthentication $webAuthn,
        private readonly IdentityAuditLogger $audit,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly UrlGeneratorInterface $urls,
        #[Autowire(service: 'limiter.identity_mfa')]
        private readonly RateLimiterFactoryInterface $mfaLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $request->isMethod('POST') && in_array($request->attributes->get('_route'), [
            'browser_identity_mfa',
            'browser_identity_webauthn_mfa_verify',
        ], true);
    }

    public function authenticate(Request $request): Passport
    {
        $session = $request->getSession();
        $accountId = $this->pendingMfa->accountId($session);

        if ($accountId === null) {
            throw new PendingMfaExpiredException();
        }

        $isWebAuthn = $request->attributes->get('_route') === 'browser_identity_webauthn_mfa_verify';
        $csrfToken = $isWebAuthn
            ? $request->headers->get('X-CSRF-Token')
            : $request->request->get('_csrf_token');

        if (!is_string($csrfToken) || !$this->csrfTokens->isTokenValid(new CsrfToken('mfa_challenge', $csrfToken))) {
            throw new InvalidCsrfTokenException('Invalid CSRF token.');
        }

        $account = $this->accounts->find($accountId);

        if (
            !$account instanceof LocalAccount
            || !$account->isActive()
            || ($isWebAuthn ? !$this->webAuthn->hasCredentials($account) : !$account->isTotpEnabled())
        ) {
            throw new PendingMfaExpiredException();
        }

        if (!$this->pendingMfa->matchesSecurityVersion($session, $account->getSecurityVersion())) {
            throw new PendingMfaExpiredException();
        }

        if ($isWebAuthn) {
            $accountId = $account->getId();
            if (
                $accountId === null
                || !$this->mfaLimiter->create('webauthn:signin:'.$accountId)->consume()->isAccepted()
                || !$this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()
                || strlen($request->getContent()) > 16384
                || !$this->webAuthn->verifyAssertion($account, $request->getContent())
            ) {
                $this->audit->record('account.webauthn_authentication_failed', $account);

                throw new BadCredentialsException('Invalid authentication code.');
            }
        } else {
            $submitted = $request->request->all();
            $otpCode = $submitted['otp_code'] ?? '';
            $recoveryCode = $submitted['recovery_code'] ?? '';

            if (!is_string($otpCode) || !is_string($recoveryCode)) {
                throw new BadCredentialsException('Invalid authentication code.');
            }

            $hasOtpCode = $otpCode !== '';
            $hasRecoveryCode = $recoveryCode !== '';

            if (
                $hasOtpCode === $hasRecoveryCode
                || ($hasOtpCode && preg_match('/\A[0-9]{6}\z/D', $otpCode) !== 1)
                || ($hasRecoveryCode && (strlen($recoveryCode) > 32 || preg_match('/\A[A-Fa-f0-9]{32}\z/D', $recoveryCode) !== 1))
            ) {
                throw new BadCredentialsException('Invalid authentication code.');
            }

            if (!$this->mfa->verifyChallenge($account, $hasOtpCode ? $otpCode : $recoveryCode)) {
                throw new BadCredentialsException('Invalid authentication code.');
            }
        }

        if (!$isWebAuthn && !$account->isTotpEnabled()) {
            throw new BadCredentialsException('Invalid authentication code.');
        }

        $successAuditEvent = $this->pendingMfa->successAuditEvent($session);
        if ($successAuditEvent === null) {
            throw new PendingMfaExpiredException();
        }
        $request->attributes->set(self::SUCCESS_AUDIT_EVENT_ATTRIBUTE, $successAuditEvent);

        return new SelfValidatingPassport(new UserBadge(
            $account->getUserIdentifier(),
            static fn (string $identifier): LocalAccount => $account,
        ));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $account = $token->getUser();
        $successAuditEvent = $request->attributes->get(self::SUCCESS_AUDIT_EVENT_ATTRIBUTE);
        if ($account instanceof LocalAccount && is_string($successAuditEvent)) {
            $this->audit->record($successAuditEvent, $account);
        }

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
