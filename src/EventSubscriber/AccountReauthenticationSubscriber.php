<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountSessionService;
use App\Identity\AccountSessionTrackingUnavailable;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

final readonly class AccountReauthenticationSubscriber implements EventSubscriberInterface
{
    private const ACTIVITY_ATTRIBUTE = '_account_reauthentication_activity';
    private const SESSION_ID_ATTRIBUTE = '_account_tracked_session_id';
    private const EXPLICIT_STEP_UP_ROUTES = [
        'account_settings_security',
        'browser_identity_mfa_enrollment',
        'account_settings_sessions',
        'account_connected_applications',
        'browser_identity_mfa_enrollment_start',
        'browser_identity_social_link_start',
    ];

    public function __construct(
        private AccountReauthenticationService $reauthentication,
        private AccountSessionService $sessions,
        private TokenStorageInterface $tokenStorage,
        private UrlGeneratorInterface $urls,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['enforceIdleTimeout', 7],
            KernelEvents::RESPONSE => ['recordSuccessfulActivity'],
        ];
    }

    public function enforceIdleTimeout(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || $event->hasResponse()) {
            return;
        }

        $request = $event->getRequest();
        $path = $request->getPathInfo();
        $account = $this->tokenStorage->getToken()?->getUser();
        if (!$account instanceof LocalAccount) {
            return;
        }

        if ($this->isStatelessPath($path)) {
            return;
        }

        if ($path === '/logout') {
            return;
        }

        if (!$request->hasSession() || !$this->sessions->isConfigured()) {
            $this->blockUnavailableTracking($event);

            return;
        }

        $session = $request->getSession();
        $request->attributes->set(self::SESSION_ID_ATTRIBUTE, $session->getId());
        try {
            $tracked = $this->sessions->recordRequest(
                $account,
                $session->getId(),
                $request->headers->get('User-Agent') ?? '',
                $request->getClientIp(),
            );
        } catch (AccountSessionTrackingUnavailable) {
            $this->blockUnavailableTracking($event);

            return;
        }

        if (!$tracked) {
            $session->invalidate();
            $this->tokenStorage->setToken(null);
            $event->setResponse(new RedirectResponse($this->urls->generate('browser_identity_signin'), Response::HTTP_SEE_OTHER));

            return;
        }

        if (!$this->reauthentication->isProtectedPath($path) || $this->reauthentication->isExemptPath($path)) {
            return;
        }

        if (
            in_array($request->attributes->get('_route'), self::EXPLICIT_STEP_UP_ROUTES, true)
            && !$this->reauthentication->hasExplicitSensitiveStepUp($account, $session)
        ) {
            $this->requireStepUp($event, explicitStepUp: true);

            return;
        }

        $activity = $this->isHtmlNavigation($request)
            ? $this->reauthentication->captureNavigationActivity($account, $session)
            : null;
        if ($activity !== null) {
            $request->attributes->set(self::ACTIVITY_ATTRIBUTE, $activity);

            return;
        }

        if ($this->reauthentication->isFresh($account, $session)) {
            return;
        }

        $this->requireStepUp($event);
    }

    private function isStatelessPath(string $path): bool
    {
        return str_starts_with($path, '/api/')
            || in_array($path, [
                '/userinfo',
                '/token',
                '/revoke',
                '/jwks',
                '/.well-known/openid-configuration',
            ], true);
    }

    private function blockUnavailableTracking(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if ($request->hasSession()) {
            $request->getSession()->invalidate();
        }
        $this->tokenStorage->setToken(null);
        $event->setResponse(new Response('Account session tracking is unavailable.', Response::HTTP_SERVICE_UNAVAILABLE));
    }

    public function recordSuccessfulActivity(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $response = $event->getResponse();
        $request = $event->getRequest();
        $account = $this->tokenStorage->getToken()?->getUser();
        $previousSessionId = $request->attributes->get(self::SESSION_ID_ATTRIBUTE);
        if (
            $account instanceof LocalAccount
            && $request->hasSession()
            && is_string($previousSessionId)
            && $previousSessionId !== $request->getSession()->getId()
        ) {
            try {
                $this->sessions->rebindSession($account, $previousSessionId, $request->getSession()->getId());
                $tracked = $this->sessions->recordRequest(
                    $account,
                    $request->getSession()->getId(),
                    $request->headers->get('User-Agent') ?? '',
                    $request->getClientIp(),
                );
                if (!$tracked) {
                    $request->getSession()->invalidate();
                    $this->tokenStorage->setToken(null);
                    $response->setStatusCode(Response::HTTP_SEE_OTHER);
                    $response->headers->set('Location', $this->urls->generate('browser_identity_signin'));
                }
            } catch (AccountSessionTrackingUnavailable) {
                $response->setStatusCode(Response::HTTP_SERVICE_UNAVAILABLE);
                $response->setContent('Account session tracking is unavailable.');
            }
        }

        if ($response->getStatusCode() < Response::HTTP_OK || $response->getStatusCode() >= Response::HTTP_BAD_REQUEST) {
            return;
        }

        $activity = $request->attributes->get(self::ACTIVITY_ATTRIBUTE);
        if (
            !is_array($activity)
            || !is_int($activity['account_id'] ?? null)
            || !is_int($activity['security_version'] ?? null)
            || !is_int($activity['timestamp'] ?? null)
        ) {
            return;
        }
        if (!$account instanceof LocalAccount || !$request->hasSession()) {
            return;
        }

        /* @var array{account_id: int, security_version: int, timestamp: int} $activity */
        $this->reauthentication->recordNavigationActivity($account, $request->getSession(), $activity);
    }

    private function requireStepUp(RequestEvent $event, bool $explicitStepUp = false): void
    {
        $request = $event->getRequest();
        $session = $request->getSession();
        $session->remove(AccountReauthenticationService::RETURN_PATH_KEY);
        $session->remove(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY);
        if ($explicitStepUp) {
            $session->set(AccountReauthenticationService::EXPLICIT_STEP_UP_KEY, true);
        }

        if ($request->isMethod('GET')) {
            $session->set(
                AccountReauthenticationService::RETURN_PATH_KEY,
                $this->reauthentication->safeReturnPath($request->getRequestUri()),
            );
        }

        $event->setResponse(new RedirectResponse(
            $this->urls->generate('account_reauthentication'),
            Response::HTTP_SEE_OTHER,
        ));
    }

    private function isHtmlNavigation(Request $request): bool
    {
        if ($request->isXmlHttpRequest() || !str_contains(strtolower($request->headers->get('Accept') ?? ''), 'text/html')) {
            return false;
        }

        $fetchSite = $request->headers->get('Sec-Fetch-Site');
        $fetchMode = $request->headers->get('Sec-Fetch-Mode');
        $fetchDestination = $request->headers->get('Sec-Fetch-Dest');

        return in_array($fetchSite, ['same-origin', 'none'], true)
            && $fetchMode === 'navigate'
            && ($fetchDestination === null || $fetchDestination === 'document');
    }
}
