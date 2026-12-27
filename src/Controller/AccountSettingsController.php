<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\AccountLegalConsent;
use App\Entity\LocalAccount;
use App\Identity\AccountActivityService;
use App\Identity\AccountAppPasswordService;
use App\Identity\AccountPasswordService;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountRuleEffect;
use App\Identity\AccountRuleType;
use App\Identity\AccountSecurityPolicyService;
use App\Identity\AccountSessionService;
use App\Identity\AccountSettingsService;
use App\Identity\IdentityAuditLogger;
use App\Identity\ProfilePhotoStorage;
use App\Identity\WebAuthnAuthentication;
use App\Oidc\OidcConsentGrantService;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Validator\ValidatorInterface;

final class AccountSettingsController extends AbstractController
{
    private const COUNTRY_ALLOWLIST_RULE_REQUIRED = 'Country allowlisting needs at least one country Allow rule. Add one before enabling it, or disable allowlisting before removing its final Allow rule.';
    private const APP_PASSWORD_ISSUE_SESSION_KEY = 'account_settings.issued_app_password';

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly AccountSettingsService $settings,
        private readonly AccountPasswordService $passwords,
        private readonly AccountSecurityPolicyService $securityPolicies,
        private readonly AccountSessionService $sessions,
        private readonly AccountActivityService $activity,
        private readonly OidcConsentGrantService $oidcGrants,
        private readonly AccountAppPasswordService $appPasswords,
        private readonly WebAuthnAuthentication $webAuthn,
        private readonly ProfilePhotoStorage $photos,
        private readonly AccountReauthenticationService $reauthentication,
        private readonly IdentityAuditLogger $audit,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly ValidatorInterface $validator,
        #[Autowire(service: 'limiter.identity_mfa')]
        private readonly RateLimiterFactoryInterface $sensitiveLimiter,
        #[Autowire(service: 'limiter.identity_verification')]
        private readonly RateLimiterFactoryInterface $verificationLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
    ) {
    }

    #[Route('/account/profile', name: 'account_settings_profile', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function profile(#[CurrentUser] LocalAccount $account): Response
    {
        return $this->renderPage('identity/account/profile.html.twig', [
            'account' => $account,
            'photo_available' => $this->photos->isAvailable(),
            'email_change_available' => $this->reauthentication->supportsPasswordStepUp($account),
        ]);
    }

    #[Route('/account/profile/email', name: 'account_settings_email_change', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function changeEmail(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_email_change')) {
            return $this->renderProfile($account, 'Your request could not be verified.', Response::HTTP_FORBIDDEN);
        }

        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'email-change')) {
            return $this->renderProfile($account, 'Too many attempts. Please wait before trying again.', Response::HTTP_TOO_MANY_REQUESTS);
        }

        $fields = $request->request->all();
        $address = $fields['email'] ?? null;
        $password = $fields['current_password'] ?? null;
        if (
            !is_string($address)
            || $this->validator->validate(trim($address), [new Assert\NotBlank(), new Assert\Email(), new Assert\Length(max: 254)])->count() > 0
            || !is_string($password)
            || $password === ''
            || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || !$this->reauthentication->completePasswordStepUp($account, $password, $request->getSession())
        ) {
            return $this->renderProfile($account, 'Enter a valid email address and verify your current password.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->settings->requestEmailChange($account, trim($address));
        $this->addFlash('status', 'If the address can be used, a verification link will be sent to it. Your current email remains active until verification.');

        return $this->redirectToRoute('account_settings_profile', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/profile/email/verify/{token}', name: 'account_settings_email_verify', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_USER')]
    public function verifyEmailChange(Request $request, #[CurrentUser] LocalAccount $account, string $token): Response
    {
        if ($request->isMethod('POST')) {
            if (!$this->hasValidCsrfToken($request, 'account_email_verify')) {
                return $this->renderEmailVerification($account, null, false, Response::HTTP_FORBIDDEN);
            }

            if (!$this->consumeLimits($account, $request, $this->verificationLimiter, 'email-verify')) {
                return $this->renderEmailVerification($account, null, false, Response::HTTP_TOO_MANY_REQUESTS);
            }

            if (!$this->settings->confirmEmailChange($token, $account)) {
                return $this->renderEmailVerification($account, null, false, Response::HTTP_CONFLICT);
            }

            $this->addFlash('status', 'Your email address has been verified and updated.');

            return $this->redirectToRoute('account_settings_profile', status: Response::HTTP_SEE_OTHER);
        }

        $usable = $this->settings->isEmailChangeTokenUsable($token, $account);

        return $this->renderEmailVerification(
            $account,
            $usable ? $token : null,
            $usable,
            $usable ? Response::HTTP_OK : Response::HTTP_GONE,
        );
    }

    #[Route('/account/profile/photo', name: 'account_settings_profile_photo', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function photo(#[CurrentUser] LocalAccount $account): Response
    {
        if (!$account->shouldShowProfilePhoto()) {
            throw $this->createNotFoundException();
        }

        $path = $this->photos->pathFor($account->getProfilePhotoKey());
        if ($path === null) {
            throw $this->createNotFoundException();
        }

        $response = new BinaryFileResponse($path);
        $response->headers->set('Cache-Control', 'private, no-store');
        $response->headers->set('Content-Type', 'image/webp');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->setContentDisposition(ResponseHeaderBag::DISPOSITION_INLINE, 'profile.webp');

        return $response;
    }

    #[Route('/account/profile/photo', name: 'account_settings_profile_photo_upload', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function uploadPhoto(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_profile_photo')) {
            return $this->renderProfile($account, 'Your request could not be verified.', Response::HTTP_FORBIDDEN);
        }

        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'photo-upload')) {
            return $this->renderProfile($account, 'Too many attempts. Please wait before trying again.', Response::HTTP_TOO_MANY_REQUESTS);
        }

        if (!$this->photos->isAvailable()) {
            return $this->renderProfile($account, 'Profile photo processing is unavailable on this server.', Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $file = $request->files->all()['photo'] ?? null;
        if (!$file instanceof UploadedFile) {
            return $this->renderProfile($account, 'Choose a JPEG, PNG, or WebP image.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->photos->replace($account, $file);
        } catch (\InvalidArgumentException) {
            return $this->renderProfile($account, 'Choose a JPEG, PNG, or WebP image smaller than 5 MB with supported dimensions.', Response::HTTP_UNPROCESSABLE_ENTITY);
        } catch (\RuntimeException) {
            return $this->renderProfile($account, 'The profile photo could not be stored. Please try again later.', Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $this->addFlash('status', 'Your profile photo has been updated.');

        return $this->redirectToRoute('account_settings_profile', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/profile/photo/remove', name: 'account_settings_profile_photo_remove', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function removePhoto(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_profile_photo_remove')) {
            return $this->renderProfile($account, 'Your request could not be verified.', Response::HTTP_FORBIDDEN);
        }

        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'photo-remove')) {
            return $this->renderProfile($account, 'Too many attempts. Please wait before trying again.', Response::HTTP_TOO_MANY_REQUESTS);
        }

        $this->photos->remove($account);
        $this->addFlash('status', 'Your profile photo has been removed.');

        return $this->redirectToRoute('account_settings_profile', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/settings', name: 'account_settings_preferences', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_USER')]
    public function preferences(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if ($request->isMethod('POST')) {
            if (!$this->hasValidCsrfToken($request, 'account_preferences')) {
                return $this->renderPreferences($account, 'Your request could not be verified.', Response::HTTP_FORBIDDEN);
            }

            $fields = $request->request->all();
            $showEmail = $fields['show_email_in_menu'] ?? null;
            $showPhoto = $fields['show_profile_photo'] ?? null;
            if (($showEmail !== null && $showEmail !== '1') || ($showPhoto !== null && $showPhoto !== '1')) {
                return $this->renderPreferences($account, 'Choose valid preference values.', Response::HTTP_UNPROCESSABLE_ENTITY);
            }

            $preferences = [
                'show_email_in_menu' => $showEmail === '1',
                'show_profile_photo' => $showPhoto === '1',
            ];
            if ($account->getAccountPreferences() !== $preferences) {
                $this->entityManager->wrapInTransaction(function () use ($account, $preferences): void {
                    $account->setAccountPreferences($preferences['show_email_in_menu'], $preferences['show_profile_photo']);
                    $this->audit->record('account.preferences_updated', $account);
                });
            }

            $this->addFlash('status', 'Your account preferences have been saved.');

            return $this->redirectToRoute('account_settings_preferences', status: Response::HTTP_SEE_OTHER);
        }

        return $this->renderPreferences($account);
    }

    #[Route('/account/privacy', name: 'account_settings_privacy', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function privacy(#[CurrentUser] LocalAccount $account): Response
    {
        $consent = $this->entityManager->getRepository(AccountLegalConsent::class)->findOneBy(['account' => $account]);

        return $this->renderPage('identity/account/privacy.html.twig', [
            'account' => $account,
            'consent' => $consent,
        ]);
    }

    #[Route('/account/security', name: 'account_settings_security', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function security(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        return $this->renderSecurity($account, issuedAppPassword: $this->consumeIssuedAppPassword($request, $account));
    }

    #[Route('/account/sessions', name: 'account_settings_sessions', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function sessions(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        return $this->renderSessions($account, $request->getSession()->getId());
    }

    #[Route('/account/sessions/{sessionId}/revoke', name: 'account_settings_session_revoke', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function revokeSession(Request $request, #[CurrentUser] LocalAccount $account, int $sessionId): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_session_revoke')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'session-revoke')
        ) {
            return $this->renderSessions(
                $account,
                $request->getSession()->getId(),
                'Your request could not be verified or is temporarily rate limited.',
                Response::HTTP_FORBIDDEN,
            );
        }

        $fields = $request->request->all();
        $password = $fields['current_password'] ?? null;
        $currentSessionId = $request->getSession()->getId();
        if (
            !is_string($password)
            || !$this->completePasswordStepUp($request, $account, $password)
            || !$this->sessions->revokeRemoteSession($account, $sessionId, $currentSessionId, $request->getSession())
        ) {
            return $this->renderSessions(
                $account,
                $request->getSession()->getId(),
                'Verify your current password and choose one of your other active sessions.',
                Response::HTTP_UNPROCESSABLE_ENTITY,
            );
        }

        $this->addFlash('status', 'The selected session has been revoked.');

        return $this->redirectToRoute('account_settings_sessions', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/sessions/revoke-others', name: 'account_settings_sessions_revoke_others', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function revokeOtherSessions(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_sessions_revoke_others')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'sessions-revoke-others')
        ) {
            return $this->renderSessions(
                $account,
                $request->getSession()->getId(),
                'Your request could not be verified or is temporarily rate limited.',
                Response::HTTP_FORBIDDEN,
            );
        }

        $fields = $request->request->all();
        $password = $fields['current_password'] ?? null;
        $currentSessionId = $request->getSession()->getId();
        if (!is_string($password) || !$this->completePasswordStepUp($request, $account, $password)) {
            return $this->renderSessions(
                $account,
                $request->getSession()->getId(),
                'Verify your current password before signing out other sessions.',
                Response::HTTP_UNPROCESSABLE_ENTITY,
            );
        }

        $revokedCount = $this->sessions->revokeOtherSessions($account, $currentSessionId, $request->getSession());
        $this->addFlash('status', $revokedCount > 0
            ? 'Other active sessions have been revoked.'
            : 'There were no other active sessions to revoke.');

        return $this->redirectToRoute('account_settings_sessions', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/activity', name: 'account_settings_activity', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function activityHistory(#[CurrentUser] LocalAccount $account): Response
    {
        return $this->renderPage('identity/account/activity.html.twig', [
            'history' => $this->activity->historyForAccount($account),
        ]);
    }

    #[Route('/account/connected-applications', name: 'account_connected_applications', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function connectedApplications(#[CurrentUser] LocalAccount $account): Response
    {
        return $this->renderPage('identity/account/applications.html.twig', [
            'applications' => $this->oidcGrants->applicationsForAccount($account),
            'password_step_up_available' => $this->reauthentication->supportsPasswordStepUp($account),
        ]);
    }

    #[Route('/account/applications/{clientId}/revoke', name: 'account_connected_application_revoke', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function revokeConnectedApplication(
        Request $request,
        #[CurrentUser] LocalAccount $account,
        string $clientId,
    ): Response {
        if (
            !$this->hasValidCsrfToken($request, 'account_oidc_consent_revoke')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'oidc-consent-revoke')
        ) {
            return $this->renderApplications(
                $account,
                'Your request could not be verified or is temporarily rate limited.',
                Response::HTTP_FORBIDDEN,
            );
        }

        $password = $request->request->all()['current_password'] ?? null;
        if (!is_string($password) || !$this->completePasswordStepUp($request, $account, $password)) {
            return $this->renderApplications(
                $account,
                'Verify your current password before revoking application access.',
                Response::HTTP_UNPROCESSABLE_ENTITY,
            );
        }

        $residualSeconds = $this->oidcGrants->revokeForAccount($account, $clientId, $request->getSession());
        if ($residualSeconds === null) {
            return $this->renderApplications(
                $account,
                'The application grant could not be found or revoked.',
                Response::HTTP_UNPROCESSABLE_ENTITY,
            );
        }

        $this->addFlash('status', $residualSeconds > 0
            ? sprintf('Application access was revoked. External offline JWT validators may accept previously issued access tokens for up to %d more seconds.', $residualSeconds)
            : 'Application access and refresh tokens were revoked. No unexpired access token remains.');

        return $this->redirectToRoute('account_connected_applications', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/password', name: 'account_settings_password_change', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function changePassword(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_password_change')) {
            return $this->renderSecurity($account, 'Your request could not be verified.', status: Response::HTTP_FORBIDDEN);
        }
        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'password-change')) {
            return $this->renderSecurity($account, 'Too many attempts. Please wait before trying again.', status: Response::HTTP_TOO_MANY_REQUESTS);
        }

        $fields = $request->request->all();
        $currentPassword = $fields['current_password'] ?? null;
        $newPassword = $fields['new_password'] ?? null;
        $confirmPassword = $fields['confirm_password'] ?? null;
        if (
            !is_string($newPassword)
            || !is_string($confirmPassword)
            || strlen($newPassword) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || $newPassword !== $confirmPassword
        ) {
            return $this->renderSecurity($account, 'Enter a different password that meets the 12-character minimum.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if ($account->getPassword() === null) {
            if (!$this->reauthentication->hasExplicitSensitiveStepUp($account, $request->getSession())
                || !$this->passwords->enroll($account, $newPassword)
            ) {
                return $this->renderSecurity($account, 'Confirm your identity with a passkey or use account recovery before setting a password.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
            }
        } elseif (!is_string($currentPassword)
            || !$this->completePasswordStepUp($request, $account, $currentPassword)
            || !$this->passwords->change($account, $currentPassword, $newPassword)
        ) {
            return $this->renderSecurity($account, 'Enter your current password and a different password that meets the 12-character minimum.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'Your password has been changed. Sign in again to continue.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/rules', name: 'account_settings_security_rule_add', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function addSecurityRule(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_security_rule')) {
            return $this->renderSecurity($account, 'Your request could not be verified.', status: Response::HTTP_FORBIDDEN);
        }
        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'security-rule-add')) {
            return $this->renderSecurity($account, 'Too many attempts. Please wait before trying again.', status: Response::HTTP_TOO_MANY_REQUESTS);
        }

        $fields = $request->request->all();
        $type = is_string($fields['rule_type'] ?? null) ? AccountRuleType::tryFrom($fields['rule_type']) : null;
        $effect = is_string($fields['effect'] ?? null) ? AccountRuleEffect::tryFrom($fields['effect']) : null;
        $value = $fields['rule_value'] ?? null;
        $password = $fields['current_password'] ?? null;
        if (
            $type === null
            || $effect === null
            || !is_string($value)
            || strlen($value) > 255
            || !is_string($password)
            || !$this->completePasswordStepUp($request, $account, $password)
            || !$this->securityPolicies->addRule($account, $type, $effect, $value)
        ) {
            return $this->renderSecurity($account, 'Enter a valid unique rule and verify your current password.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'The security rule has been saved.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/rules/{ruleId}/remove', name: 'account_settings_security_rule_remove', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function removeSecurityRule(Request $request, #[CurrentUser] LocalAccount $account, int $ruleId): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_security_rule_remove')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'security-rule-remove')
        ) {
            return $this->renderSecurity($account, 'Your request could not be verified or is temporarily rate limited.', status: Response::HTTP_FORBIDDEN);
        }

        $password = $request->request->all()['current_password'] ?? null;
        if (!is_string($password) || !$this->completePasswordStepUp($request, $account, $password)) {
            return $this->renderSecurity($account, 'Verify your current password and choose one of your own rules.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            if (!$this->securityPolicies->removeRule($account, $ruleId)) {
                return $this->renderSecurity($account, 'Verify your current password and choose one of your own rules.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
            }
        } catch (\DomainException) {
            return $this->renderSecurity($account, self::COUNTRY_ALLOWLIST_RULE_REQUIRED, status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'The security rule has been removed.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/country-allowlist', name: 'account_settings_country_allowlist', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function setCountryAllowlist(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_country_allowlist')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'country-allowlist')
        ) {
            return $this->renderSecurity($account, 'Your request could not be verified or is temporarily rate limited.', status: Response::HTTP_FORBIDDEN);
        }

        $fields = $request->request->all();
        $enabled = $fields['enabled'] ?? null;
        $password = $fields['current_password'] ?? null;
        if (
            !in_array($enabled, ['0', '1'], true)
            || !is_string($password)
            || !$this->completePasswordStepUp($request, $account, $password)
        ) {
            return $this->renderSecurity($account, 'Verify your current password and choose a valid allowlist setting.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->securityPolicies->setCountryAllowlistEnabled($account, $enabled === '1');
        } catch (\DomainException) {
            return $this->renderSecurity($account, self::COUNTRY_ALLOWLIST_RULE_REQUIRED, status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'Your country allowlist setting has been saved.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/app-passwords', name: 'account_settings_app_password_create', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function createAppPassword(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        if (!$this->hasValidCsrfToken($request, 'account_app_password_create')) {
            return $this->renderSecurity($account, 'Your request could not be verified.', status: Response::HTTP_FORBIDDEN);
        }
        if (!$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'app-password-create')) {
            return $this->renderSecurity($account, 'Too many attempts. Please wait before trying again.', status: Response::HTTP_TOO_MANY_REQUESTS);
        }

        $fields = $request->request->all();
        $label = $fields['label'] ?? null;
        $password = $fields['current_password'] ?? null;
        if (!is_string($label) || !is_string($password) || !$this->completePasswordStepUp($request, $account, $password)) {
            return $this->renderSecurity($account, 'Enter an app-password name and verify your current password.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $issued = $this->appPasswords->issue($account, $label);
        } catch (\InvalidArgumentException) {
            return $this->renderSecurity($account, 'Use a name of at most 80 characters; no more than ten app passwords may be active.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $accountId = $account->getId();
        if ($accountId === null) {
            throw new \LogicException('An app password can only be issued to a persisted account.');
        }

        $request->getSession()->set(self::APP_PASSWORD_ISSUE_SESSION_KEY, [
            'account_id' => $accountId,
            'token' => $issued->token,
        ]);

        $response = $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    #[Route('/account/security/app-passwords/{passwordId}/revoke', name: 'account_settings_app_password_revoke', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function revokeAppPassword(Request $request, #[CurrentUser] LocalAccount $account, int $passwordId): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_app_password_revoke')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'app-password-revoke')
        ) {
            return $this->renderSecurity($account, 'Your request could not be verified or is temporarily rate limited.', status: Response::HTTP_FORBIDDEN);
        }

        $password = $request->request->all()['current_password'] ?? null;
        if (
            !is_string($password)
            || !$this->completePasswordStepUp($request, $account, $password)
            || !$this->appPasswords->revoke($account, $passwordId)
        ) {
            return $this->renderSecurity($account, 'Verify your current password and choose one of your own active app passwords.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'The app password has been revoked.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/security/webauthn/{credentialId}/remove', name: 'account_settings_webauthn_remove', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function removeWebAuthn(Request $request, #[CurrentUser] LocalAccount $account, int $credentialId): Response
    {
        if (
            !$this->hasValidCsrfToken($request, 'account_webauthn_remove')
            || !$this->consumeLimits($account, $request, $this->sensitiveLimiter, 'webauthn-remove')
        ) {
            return $this->renderSecurity($account, 'Your request could not be verified or is temporarily rate limited.', status: Response::HTTP_FORBIDDEN);
        }

        $password = $request->request->all()['current_password'] ?? null;
        if (
            !is_string($password)
            || !$this->completePasswordStepUp($request, $account, $password)
            || !$this->webAuthn->removeCredential($account, $credentialId)
        ) {
            return $this->renderSecurity($account, 'Verify your current password and choose one of your own passkeys.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->audit->record('account.webauthn_credential_removed', $account);
        $this->addFlash('status', 'The passkey has been removed.');

        return $this->redirectToRoute('account_settings_security', status: Response::HTTP_SEE_OTHER);
    }

    /** @param array<string, mixed> $context */
    private function renderPage(string $template, array $context, int $status = Response::HTTP_OK): Response
    {
        $response = $this->render($template, $context);
        $response->setStatusCode($status);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    private function renderProfile(LocalAccount $account, ?string $error = null, int $status = Response::HTTP_OK): Response
    {
        return $this->renderPage('identity/account/profile.html.twig', [
            'account' => $account,
            'photo_available' => $this->photos->isAvailable(),
            'email_change_available' => $this->reauthentication->supportsPasswordStepUp($account),
            'error' => $error,
        ], $status);
    }

    private function renderPreferences(
        LocalAccount $account,
        ?string $error = null,
        int $status = Response::HTTP_OK,
    ): Response {
        return $this->renderPage('identity/account/settings.html.twig', [
            'account' => $account,
            'error' => $error,
        ], $status);
    }

    private function renderSecurity(
        LocalAccount $account,
        ?string $error = null,
        ?string $issuedAppPassword = null,
        int $status = Response::HTTP_OK,
    ): Response {
        return $this->renderPage('identity/account/security.html.twig', [
            'account' => $account,
            'security_rules' => $this->securityPolicies->rulesFor($account),
            'app_passwords' => $this->appPasswords->listFor($account),
            'webauthn_credentials' => $this->webAuthn->credentialsFor($account),
            'tracked_sessions' => $this->sessions->recentForAccount($account, limit: 5),
            'webauthn_available' => $this->webAuthn->isConfigured(),
            'password_step_up_available' => $this->reauthentication->supportsPasswordStepUp($account),
            'password_enrollment_available' => $this->reauthentication->supportsWebAuthnStepUp($account),
            'webauthn_registration_available' => $this->webAuthn->isConfigured()
                && count($this->webAuthn->credentialsFor($account)) < 10
                && ($this->reauthentication->supportsPasswordStepUp($account) || $account->getPassword() === null),
            'webauthn_registration_requires_password' => $this->reauthentication->supportsPasswordStepUp($account),
            'issued_app_password' => $issuedAppPassword,
            'error' => $error,
        ], $status);
    }

    private function consumeIssuedAppPassword(Request $request, LocalAccount $account): ?string
    {
        $session = $request->getSession();
        $pending = $session->get(self::APP_PASSWORD_ISSUE_SESSION_KEY);
        $session->remove(self::APP_PASSWORD_ISSUE_SESSION_KEY);

        if (!is_array($pending) || count($pending) !== 2) {
            return null;
        }

        $accountId = $account->getId();
        $pendingAccountId = $pending['account_id'] ?? null;
        $token = $pending['token'] ?? null;
        if (
            $accountId === null
            || !is_int($pendingAccountId)
            || $pendingAccountId !== $accountId
            || !is_string($token)
            || preg_match('/\Aciam_ap_[a-f0-9]{32}\.[A-Za-z0-9_-]{43}\z/', $token) !== 1
        ) {
            return null;
        }

        return $token;
    }

    private function renderSessions(
        LocalAccount $account,
        string $currentSessionId,
        ?string $error = null,
        int $status = Response::HTTP_OK,
    ): Response {
        return $this->renderPage('identity/account/sessions.html.twig', [
            'sessions' => $this->sessions->recentForAccount($account, $currentSessionId),
            'password_step_up_available' => $this->reauthentication->supportsPasswordStepUp($account),
            'error' => $error,
        ], $status);
    }

    private function renderApplications(
        LocalAccount $account,
        ?string $error = null,
        int $status = Response::HTTP_OK,
    ): Response {
        return $this->renderPage('identity/account/applications.html.twig', [
            'applications' => $this->oidcGrants->applicationsForAccount($account),
            'password_step_up_available' => $this->reauthentication->supportsPasswordStepUp($account),
            'error' => $error,
        ], $status);
    }

    private function completePasswordStepUp(Request $request, LocalAccount $account, string $password): bool
    {
        return $password !== ''
            && strlen($password) <= AccountReauthenticationService::MAX_PASSWORD_LENGTH
            && $this->reauthentication->completePasswordStepUp($account, $password, $request->getSession());
    }

    private function renderEmailVerification(
        LocalAccount $account,
        ?string $token,
        bool $usable,
        int $status,
    ): Response {
        $response = $this->renderPage('identity/account/email_change_verification.html.twig', [
            'account' => $account,
            'token' => $token,
            'usable' => $usable,
        ], $status);
        $response->headers->set('Referrer-Policy', 'no-referrer');

        return $response;
    }

    private function hasValidCsrfToken(Request $request, string $tokenId): bool
    {
        $token = $request->request->all()['_csrf_token'] ?? null;

        return is_string($token)
            && strlen($token) <= 256
            && $this->csrfTokens->isTokenValid(new CsrfToken($tokenId, $token));
    }

    private function consumeLimits(
        LocalAccount $account,
        Request $request,
        RateLimiterFactoryInterface $accountLimiter,
        string $purpose,
    ): bool {
        $accountId = $account->getId();
        if ($accountId === null) {
            return false;
        }

        $accountAccepted = $accountLimiter->create('account-settings:'.$purpose.':'.$accountId)->consume()->isAccepted();
        $ipAccepted = $this->ipLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted();

        return $accountAccepted && $ipAccepted;
    }
}
