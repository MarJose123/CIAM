<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Identity\IdentityAuditLogger;
use App\Identity\PendingSocialRegistrationStore;
use App\Identity\SocialAuthenticationFlow;
use App\Identity\SocialIdentityService;
use App\Identity\SocialProvider;
use App\Identity\SocialProviderConfiguration;
use App\Identity\SocialProviderProfileMapper;
use App\Identity\WebAuthnAuthentication;
use App\Security\Exception\MfaRequiredException;
use App\Security\Exception\SocialAuthenticationException;
use App\Security\Exception\SocialRegistrationPendingException;
use KnpU\OAuth2ClientBundle\Client\ClientRegistry;
use KnpU\OAuth2ClientBundle\Client\OAuth2Client;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Util\TargetPathTrait;

final class SocialLoginAuthenticator extends \KnpU\OAuth2ClientBundle\Security\Authenticator\OAuth2Authenticator
{
    use TargetPathTrait;

    public function __construct(
        private readonly ClientRegistry $clients,
        private readonly SocialProviderConfiguration $providers,
        private readonly SocialProviderProfileMapper $profiles,
        private readonly SocialIdentityService $identities,
        private readonly SocialAuthenticationFlow $flows,
        private readonly PendingSocialRegistrationStore $pendingSocialRegistrations,
        private readonly PendingMfaSession $pendingMfa,
        private readonly WebAuthnAuthentication $webAuthn,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly IdentityAuditLogger $audit,
        private readonly UrlGeneratorInterface $urls,
        #[Autowire(service: 'limiter.identity_signup')]
        private readonly RateLimiterFactoryInterface $signupLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $authenticationLimiter,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $request->attributes->get('_route') === 'browser_identity_social_callback';
    }

    public function authenticate(Request $request): Passport
    {
        $providerValue = $request->attributes->get('provider');
        $provider = is_string($providerValue) ? SocialProvider::tryFrom($providerValue) : null;

        if ($provider === null) {
            throw new NotFoundHttpException();
        }

        if (!$this->providers->isConfigured($provider)) {
            $this->clearCallback($request, $provider);
            throw new NotFoundHttpException();
        }

        if ($request->query->has('error')
            || !$this->authenticationLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()
        ) {
            $this->reject($request, $provider);
        }

        $client = $this->clients->getClient($provider->value);

        try {
            $accessToken = $client->getAccessToken();
            $owner = $client->fetchUserFromToken($accessToken);
        } catch (IdentityProviderException|\RuntimeException) {
            $this->reject($request, $provider);
        } finally {
            $request->getSession()->remove(OAuth2Client::OAUTH2_SESSION_STATE_KEY);
        }

        $profile = $this->profiles->map($provider, $owner);
        $state = $request->query->get('state');

        if ($profile === null || !is_string($state)) {
            $this->reject($request, $provider);
        }

        $intent = $this->flows->consume($request->getSession(), $provider, $state);
        if ($intent === null) {
            $this->reject($request, $provider);
        }

        if ($intent->accountId !== null) {
            $currentUser = $this->tokenStorage->getToken()?->getUser();

            if (!$currentUser instanceof LocalAccount
                || $currentUser->getId() !== $intent->accountId
                || !$this->identities->link($currentUser, $provider, $profile->subject)
            ) {
                $this->reject($request, $provider, recordAudit: false);
            }

            $request->attributes->set('social_authentication_mode', 'link');

            return $this->passport($currentUser);
        }

        if ($this->tokenStorage->getToken()?->getUser() instanceof LocalAccount) {
            $this->reject($request, $provider);
        }

        $account = $this->identities->findAccount($provider, $profile->subject);

        if ($account === null) {
            if ($profile->email === null
                || !$this->signupLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()
            ) {
                $this->audit->record('account.social_signup_rejected');
                $this->reject($request, $provider);
            }

            $this->pendingSocialRegistrations->begin($request->getSession(), $provider, $profile);

            throw new SocialRegistrationPendingException();
        }

        if (!$account->isActive()) {
            $this->reject($request, $provider);
        }

        if ($account->isTotpEnabled() || $this->webAuthn->hasCredentials($account)) {
            $accountId = $account->getId();

            if ($accountId === null) {
                $this->reject($request, $provider);
            }

            $this->pendingMfa->start(
                $request->getSession(),
                $accountId,
                $account->getSecurityVersion(),
                socialAuthentication: true,
            );
            throw new MfaRequiredException();
        }

        $request->attributes->set('social_authentication_mode', 'login');

        return $this->passport($account);
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $this->pendingMfa->clear($request->getSession());

        if ($request->attributes->get('social_authentication_mode') === 'link') {
            $session = $request->getSession();
            if ($session instanceof FlashBagAwareSessionInterface) {
                $session->getFlashBag()->add('status', 'The social account has been linked.');
            }

            return new RedirectResponse($this->urls->generate('browser_identity_account'));
        }

        $account = $token->getUser();
        if ($account instanceof LocalAccount) {
            $this->audit->record('account.social_authentication_succeeded', $account);
        }

        $targetPath = $this->getTargetPath($request->getSession(), $firewallName);
        $this->removeTargetPath($request->getSession(), $firewallName);

        return new RedirectResponse(SafeRedirectPath::resolve(
            $targetPath,
            $this->urls->generate('browser_identity_home'),
        ));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        if ($exception instanceof MfaRequiredException) {
            return new RedirectResponse($this->urls->generate('browser_identity_mfa'));
        }

        if ($exception instanceof SocialRegistrationPendingException) {
            return new RedirectResponse($this->urls->generate('browser_identity_social_complete'));
        }

        $session = $request->getSession();
        if ($session instanceof FlashBagAwareSessionInterface) {
            $session->getFlashBag()->add(
                'error',
                'We could not complete social sign-in. Sign in to your account and link the provider from account settings if you already have an account.',
            );
        }

        return new RedirectResponse($this->urls->generate('browser_identity_signin'));
    }

    private function passport(LocalAccount $account): SelfValidatingPassport
    {
        return new SelfValidatingPassport(new UserBadge(
            $account->getUserIdentifier(),
            static fn (string $identifier): LocalAccount => $account,
        ));
    }

    private function reject(Request $request, SocialProvider $provider, bool $recordAudit = true): never
    {
        $this->clearCallback($request, $provider);
        if ($recordAudit) {
            $this->audit->record('account.social_login_failed');
        }
        throw new SocialAuthenticationException();
    }

    private function clearCallback(Request $request, SocialProvider $provider): void
    {
        $request->getSession()->remove(OAuth2Client::OAUTH2_SESSION_STATE_KEY);
        $this->flows->discardProvider($request->getSession(), $provider);
    }
}
