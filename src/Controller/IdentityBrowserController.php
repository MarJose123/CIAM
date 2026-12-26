<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Entity\SocialIdentity;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountRecoveryService;
use App\Identity\LegalConsentAcknowledgement;
use App\Identity\LegalPolicy;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\PendingSocialRegistration;
use App\Identity\PendingSocialRegistrationStore;
use App\Identity\RecoveryRequestDispatcher;
use App\Identity\SocialProviderConfiguration;
use App\Identity\TotpEnrollment;
use App\Identity\TotpMfaService;
use App\Repository\SocialIdentityRepository;
use App\Security\PendingMfaSession;
use Endroid\QrCode\QrCode;
use Endroid\QrCode\Writer\SvgWriter;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Form\Extension\Core\Type\CheckboxType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\Extension\Core\Type\HiddenType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;
use Symfony\Component\Validator\Constraints as Assert;

final class IdentityBrowserController extends AbstractController
{
    public function __construct(
        private readonly AccountLifecycleService $lifecycle,
        private readonly AccountReauthenticationService $reauthentication,
        private readonly AccountRecoveryService $recovery,
        private readonly RecoveryRequestDispatcher $recoveryRequests,
        private readonly TotpMfaService $mfa,
        private readonly PendingMfaSession $pendingMfa,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly SocialProviderConfiguration $socialProviders,
        private readonly SocialIdentityRepository $socialIdentities,
        private readonly LegalPolicyConfiguration $legalPolicies,
        private readonly PendingSocialRegistrationStore $pendingSocialRegistrations,
        #[Autowire(service: 'limiter.identity_signup')]
        private readonly RateLimiterFactoryInterface $signupLimiter,
        #[Autowire(service: 'limiter.identity_verification')]
        private readonly RateLimiterFactoryInterface $verificationLimiter,
        #[Autowire(service: 'limiter.identity_recovery')]
        private readonly RateLimiterFactoryInterface $recoveryLimiter,
        #[Autowire(service: 'limiter.identity_authentication_ip')]
        private readonly RateLimiterFactoryInterface $authenticationIpLimiter,
        #[Autowire(service: 'limiter.identity_mfa')]
        private readonly RateLimiterFactoryInterface $mfaLimiter,
    ) {
    }

    #[Route('/', name: 'browser_identity_home', methods: ['GET'])]
    public function home(): Response
    {
        return $this->redirectToRoute(
            $this->isGranted('ROLE_USER') ? 'browser_identity_account' : 'browser_identity_signin',
        );
    }

    #[Route('/signin', name: 'browser_identity_signin', methods: ['GET', 'POST'])]
    public function signIn(AuthenticationUtils $authenticationUtils): Response
    {
        if ($this->isGranted('ROLE_USER')) {
            return $this->redirectToRoute('browser_identity_account');
        }

        return $this->render('identity/login.html.twig', [
            'last_username' => $authenticationUtils->getLastUsername(),
            'has_error' => $authenticationUtils->getLastAuthenticationError() !== null,
            'csrf_token' => $this->csrfTokens->getToken('authenticate')->getValue(),
            'social_providers' => $this->socialProviders->enabledProviders(),
        ]);
    }

    #[Route('/login', name: 'browser_identity_legacy_login', methods: ['GET'])]
    public function legacySignIn(): Response
    {
        if ($this->isGranted('ROLE_USER')) {
            return $this->redirectToRoute('browser_identity_account');
        }

        return $this->redirectToRoute('browser_identity_signin', [], Response::HTTP_MOVED_PERMANENTLY);
    }

    #[Route('/signin/mfa', name: 'browser_identity_mfa', methods: ['GET', 'POST'])]
    public function mfaChallenge(Request $request): Response
    {
        if ($this->pendingMfa->accountId($request->getSession()) === null) {
            $this->addFlash('error', 'Your sign-in attempt expired. Please sign in again.');

            return $this->redirectToRoute('browser_identity_signin');
        }

        return $this->render('identity/mfa_challenge.html.twig', [
            'csrf_token' => $this->csrfTokens->getToken('mfa_challenge')->getValue(),
        ]);
    }

    #[Route('/login/mfa', name: 'browser_identity_legacy_mfa', methods: ['GET'])]
    public function legacyMfaChallenge(): Response
    {
        return $this->redirectToRoute('browser_identity_mfa', [], Response::HTTP_MOVED_PERMANENTLY);
    }

    #[Route('/register', name: 'browser_identity_register', methods: ['GET', 'POST'])]
    public function register(Request $request): Response
    {
        if ($this->isGranted('ROLE_USER')) {
            return $this->redirectToRoute('browser_identity_account');
        }

        $form = $this->registrationForm();
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && $this->isRateLimited($this->signupLimiter, $request);

        if ($formValid && !$rateLimited) {
            $acknowledgement = $this->legalConsentAcknowledgement($form);
            if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
                return $this->renderLegalForm('identity/register.html.twig', $form, $rateLimited, stale: $this->legalPolicies->isAvailable(), additional: [
                    'social_providers' => $this->socialProviders->enabledProviders(),
                ]);
            }

            $this->lifecycle->register(
                $this->stringField($form, 'email'),
                $this->stringField($form, 'password'),
                $this->stringField($form, 'given_name'),
                $this->stringField($form, 'family_name'),
                $acknowledgement,
            );
            $this->addFlash('success', 'Registration request received. If an account can be registered, verification instructions will be sent. Email verification is required before sign-in.');

            return $this->redirectToRoute('browser_identity_register');
        }

        return $this->renderLegalForm('identity/register.html.twig', $form, $rateLimited, additional: [
            'social_providers' => $this->socialProviders->enabledProviders(),
        ]);
    }

    #[Route('/verify-email/{token}', name: 'browser_identity_verify', methods: ['GET', 'POST'])]
    public function verifyEmail(Request $request, string $token): Response
    {
        if (!$this->isTokenFormat($token)) {
            return $this->render('identity/link_status.html.twig', [
                'title' => 'Email verification',
                'message' => 'This verification link is invalid or has expired.',
            ]);
        }

        $form = $this->confirmationForm('identity_verify');
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && $this->isRateLimited($this->verificationLimiter, $request);

        if ($formValid && !$rateLimited) {
            $this->lifecycle->verifyEmail($token);
            $this->addFlash('status', 'If the verification link is valid, the account status has been updated.');

            return $this->redirectToRoute('browser_identity_signin');
        }

        return $this->renderBrowserForm('identity/verify_email.html.twig', $form, $rateLimited);
    }

    #[Route('/invitation/accept/{token}', name: 'browser_identity_invitation_accept', methods: ['GET', 'POST'])]
    public function acceptInvitation(Request $request, string $token): Response
    {
        if (!$this->isTokenFormat($token)) {
            return $this->render('identity/link_status.html.twig', [
                'title' => 'Accept invitation',
                'message' => 'This invitation link is invalid or has expired.',
            ]);
        }

        $form = $this->invitationForm();
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && $this->isRateLimited($this->verificationLimiter, $request);

        if ($formValid && !$rateLimited) {
            $acknowledgement = $this->legalConsentAcknowledgement($form);
            if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
                return $this->renderLegalForm('identity/invitation_accept.html.twig', $form, $rateLimited, stale: $this->legalPolicies->isAvailable());
            }

            $this->lifecycle->acceptInvitation(
                $token,
                $this->stringField($form, 'password'),
                $this->stringField($form, 'given_name'),
                $this->stringField($form, 'family_name'),
                $acknowledgement,
            );
            $this->addFlash('status', 'If the invitation link is valid, the account is ready to use.');

            return $this->redirectToRoute('browser_identity_signin');
        }

        return $this->renderLegalForm('identity/invitation_accept.html.twig', $form, $rateLimited);
    }

    #[Route('/register/social/complete', name: 'browser_identity_social_complete', methods: ['GET', 'POST'])]
    public function completeSocialRegistration(Request $request): Response
    {
        $pending = $this->pendingSocialRegistrations->get($request->getSession());
        if ($pending === null) {
            return $this->render('identity/link_status.html.twig', [
                'title' => 'Complete social registration',
                'message' => 'This registration session is invalid or has expired. Start social sign-in again.',
            ], new Response(status: Response::HTTP_BAD_REQUEST));
        }

        $form = $this->socialCompletionForm($pending);
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && $this->isRateLimited($this->signupLimiter, $request);

        if ($formValid && !$rateLimited) {
            $acknowledgement = $this->legalConsentAcknowledgement($form);
            if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
                return $this->renderLegalForm(
                    'identity/social_registration_complete.html.twig',
                    $form,
                    $rateLimited,
                    stale: $this->legalPolicies->isAvailable(),
                    additional: ['pending_email' => $pending->email],
                );
            }

            $account = $this->lifecycle->registerFromSocial(
                $pending->provider,
                $pending->subject,
                $pending->email,
                $this->stringField($form, 'given_name'),
                $this->stringField($form, 'family_name'),
                $acknowledgement,
            );
            $this->pendingSocialRegistrations->clear($request->getSession());

            if ($account === null) {
                $this->addFlash('error', 'We could not complete registration. Sign in to an existing account to link this provider.');

                return $this->redirectToRoute('browser_identity_signin');
            }

            $this->addFlash('status', 'Check your email for a verification link before signing in.');

            return $this->redirectToRoute('browser_identity_signin');
        }

        return $this->renderLegalForm(
            'identity/social_registration_complete.html.twig',
            $form,
            $rateLimited,
            additional: ['pending_email' => $pending->email],
        );
    }

    #[Route('/recovery', name: 'browser_identity_recovery_request', methods: ['GET', 'POST'])]
    public function requestRecovery(Request $request): Response
    {
        if ($this->isGranted('ROLE_USER')) {
            return $this->redirectToRoute('browser_identity_account');
        }

        $form = $this->emailForm('identity_recovery_request');
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && !$this->recoveryRequests->consumeIpLimit($request->getClientIp() ?? 'unknown');

        if ($formValid && !$rateLimited) {
            $this->recoveryRequests->dispatch($this->stringField($form, 'email'));
            $this->addFlash('status', 'If an eligible account exists, recovery instructions will be sent.');

            return $this->redirectToRoute('browser_identity_recovery_request');
        }

        return $this->renderBrowserForm('identity/recovery_request.html.twig', $form, $rateLimited);
    }

    #[Route('/recovery/reset/{token}', name: 'browser_identity_recovery_reset', methods: ['GET', 'POST'])]
    public function resetRecovery(Request $request, string $token): Response
    {
        if (!$this->isTokenFormat($token) || !$this->recovery->isResetTokenUsable($token)) {
            return $this->render('identity/link_status.html.twig', [
                'title' => 'Reset password',
                'message' => 'This recovery link is invalid or has expired.',
            ]);
        }

        $form = $this->passwordForm('identity_recovery_reset');
        $form->handleRequest($request);
        $formValid = $form->isSubmitted() && $form->isValid();
        $rateLimited = $form->isSubmitted()
            && $this->hasValidCsrfToken($form)
            && $this->isRateLimited($this->recoveryLimiter, $request);

        if ($formValid && !$rateLimited) {
            $this->recovery->reset($token, $this->stringField($form, 'password'));
            $this->addFlash('status', 'If the recovery link is valid, the password has been updated.');

            return $this->redirectToRoute('browser_identity_signin');
        }

        return $this->renderBrowserForm('identity/recovery_reset.html.twig', $form, $rateLimited);
    }

    #[Route('/account', name: 'browser_identity_account', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function account(): Response
    {
        return $this->redirectToRoute('account_settings_profile');
    }

    #[Route('/account', name: 'browser_identity_account_update', methods: ['POST'])]
    #[Route('/account/profile/edit', name: 'browser_identity_profile_edit', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function editProfile(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        $form = $this->profileForm($account->getDisplayName() ?? '');
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            $this->lifecycle->updateProfile($account, $this->stringField($form, 'display_name'));
            $this->addFlash('status', 'Your display name has been updated.');

            return $this->redirectToRoute('browser_identity_profile_edit', [], Response::HTTP_SEE_OTHER);
        }

        $identities = $this->socialIdentities->findForAccount($account);
        $linkedProviderIds = array_map(
            static fn (SocialIdentity $identity): string => $identity->getProvider()->value,
            $identities,
        );

        return $this->render('identity/account.html.twig', [
            'account' => $account,
            'form' => $form->createView(),
            'mfa_available' => $account->isActive() && !$account->isTotpEnabled(),
            'mfa_enabled' => $account->isTotpEnabled(),
            'totp_enabled' => $account->isTotpEnabled(),
            'linked_social_providers' => array_map(
                static fn (SocialIdentity $identity): string => $identity->getProvider()->label(),
                $identities,
            ),
            'linkable_social_providers' => array_values(array_filter(
                $this->socialProviders->enabledProviders(),
                static fn (array $provider): bool => !in_array($provider['id'], $linkedProviderIds, true),
            )),
        ]);
    }

    #[Route('/account/mfa', name: 'browser_identity_mfa_enrollment', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function mfaEnrollment(#[CurrentUser] LocalAccount $account): Response
    {
        if ($account->isTotpEnabled() && $account->isActive()) {
            return $this->renderMfaEnrollment(mfaEnabled: true);
        }

        $this->assertMfaEnrollmentAvailable($account);

        return $this->renderMfaEnrollment($this->mfa->pendingEnrollment($account));
    }

    #[Route('/account/mfa/enroll', name: 'browser_identity_mfa_enrollment_start', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function startMfaEnrollment(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        $this->assertMfaEnrollmentAvailable($account);
        $this->assertCsrfToken($request, 'mfa_enrollment_start');

        return $this->renderMfaEnrollment($this->mfa->beginEnrollment($account));
    }

    #[Route('/account/mfa/confirm', name: 'browser_identity_mfa_enrollment_confirm_get', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function redirectMfaEnrollmentConfirm(): Response
    {
        return $this->redirectToRoute('browser_identity_mfa_enrollment');
    }

    #[Route('/account/mfa/confirm', name: 'browser_identity_mfa_enrollment_confirm', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function confirmMfaEnrollment(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        $this->assertMfaEnrollmentAvailable($account);
        $this->assertCsrfToken($request, 'mfa_enrollment_confirm');

        $code = $request->request->get('code');
        if (!is_string($code) || strlen($code) !== 6 || preg_match('/\A\d{6}\z/D', $code) !== 1) {
            return $this->renderMfaEnrollment(
                $this->mfa->pendingEnrollment($account),
                error: 'Enter a valid six-digit code.',
            );
        }

        $recoveryCodes = $this->mfa->confirmEnrollment($account, $code);
        if ($recoveryCodes === null) {
            return $this->renderMfaEnrollment(
                $this->mfa->pendingEnrollment($account),
                error: 'We could not verify the code. Check it and try again.',
                code: $code,
            );
        }

        return $this->renderMfaEnrollment(recoveryCodes: $recoveryCodes, mfaEnabled: true);
    }

    #[Route('/account/mfa/remove', name: 'browser_identity_mfa_remove', methods: ['POST'])]
    #[IsGranted('ROLE_USER')]
    public function removeMfa(Request $request, #[CurrentUser] LocalAccount $account): Response
    {
        $this->assertCsrfToken($request, 'mfa_remove');

        $accountId = $account->getId();
        if ($accountId === null) {
            $response = $this->renderMfaEnrollment(
                error: 'We could not verify your current password. Please try again.',
                mfaEnabled: true,
            );
            $response->setStatusCode(Response::HTTP_UNPROCESSABLE_ENTITY);

            return $response;
        }

        $accountLimit = $this->mfaLimiter->create((string) $accountId)->consume();
        $ipLimit = $this->authenticationIpLimiter->create($request->getClientIp() ?? 'unknown')->consume();
        if (!$accountLimit->isAccepted() || !$ipLimit->isAccepted()) {
            $response = $this->renderMfaEnrollment(
                error: 'Too many attempts. Please wait before trying again.',
                mfaEnabled: true,
            );
            $response->setStatusCode(Response::HTTP_TOO_MANY_REQUESTS);
            $retryAfterTimestamp = max(
                $accountLimit->isAccepted()
                    ? 0
                    : $accountLimit->getRetryAfter()->getTimestamp() + $accountLimit->getRetryAfter()->getMicrosecond() / 1e6,
                $ipLimit->isAccepted()
                    ? 0
                    : $ipLimit->getRetryAfter()->getTimestamp() + $ipLimit->getRetryAfter()->getMicrosecond() / 1e6,
            );
            if ($retryAfterTimestamp > 0) {
                $response->headers->set('Retry-After', (string) max(1, (int) ceil($retryAfterTimestamp - microtime(true))));
            }

            return $response;
        }

        $password = $request->request->all()['current_password'] ?? null;
        if (
            !is_string($password)
            || $password === ''
            || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || !$this->reauthentication->isCurrentPasswordValid($account, $password)
        ) {
            $response = $this->renderMfaEnrollment(
                error: 'We could not verify your current password. Please try again.',
                mfaEnabled: true,
            );
            $response->setStatusCode(Response::HTTP_UNPROCESSABLE_ENTITY);

            return $response;
        }

        if ($this->mfa->disable($account)) {
            $this->addFlash('status', 'Multi-factor authentication has been removed.');
        }

        return $this->redirectToRoute('browser_identity_mfa_enrollment', [], Response::HTTP_SEE_OTHER);
    }

    private function registrationForm(): FormInterface
    {
        $form = $this->createFormBuilder([], ['csrf_token_id' => 'identity_signup']);
        $this->addRegistrationNameFields($form);

        $form
            ->add('email', EmailType::class, [
                'label' => 'Email address',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter an email address.'),
                    new Assert\Email(message: 'Enter a valid email address.'),
                    new Assert\Length(max: 254, maxMessage: 'Email address must be 254 characters or fewer.'),
                ],
                'attr' => [
                    'autocomplete' => 'email',
                    'maxlength' => 254,
                    'aria-describedby' => 'form_email_errors',
                ],
            ])
            ->add('password', PasswordType::class, [
                'label' => 'Password',
                'help' => 'Must be at least 12 characters long.',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter a password.'),
                    new Assert\Regex(
                        pattern: '/\A[\s\S]{12,1024}\z/',
                        message: 'Use a strong password with at least 12 characters.',
                    ),
                    new Assert\NotCompromisedPassword(
                        message: 'This password has appeared in a data breach. Please choose a different password.',
                    ),
                ],
                'attr' => [
                    'autocomplete' => 'new-password',
                    'maxlength' => 1024,
                    'aria-describedby' => 'form_password_errors',
                ],
            ]);

        $this->addLegalConsentFields($form, required: true);

        return $form->getForm();
    }

    private function invitationForm(): FormInterface
    {
        $form = $this->createFormBuilder([], ['csrf_token_id' => 'identity_invitation']);
        $this->addRegistrationNameFields($form);
        $this->addLegalConsentFields($form);

        return $this->addPasswordField($form, 'New password')->getForm();
    }

    private function socialCompletionForm(PendingSocialRegistration $pending): FormInterface
    {
        $form = $this->createFormBuilder(
            ['given_name' => $pending->givenName ?? '', 'family_name' => $pending->familyName ?? ''],
            ['csrf_token_id' => 'identity_social_registration'],
        );
        $this->addRegistrationNameFields($form);
        $this->addLegalConsentFields($form, required: true);

        return $form->add('complete', SubmitType::class, ['label' => 'Complete registration'])->getForm();
    }

    private function addRegistrationNameFields(FormBuilderInterface $form): void
    {
        foreach (['given_name' => 'First Name', 'family_name' => 'Last Name'] as $field => $label) {
            $form->add($field, TextType::class, [
                'label' => $label,
                'constraints' => [
                    new Assert\NotBlank(message: sprintf('Enter your %s.', strtolower($label)), normalizer: 'trim'),
                    new Assert\Length(
                        max: 120,
                        maxMessage: sprintf('%s must be 120 characters or fewer.', $label),
                    ),
                    new Assert\Regex(
                        pattern: '/\A[^\x00-\x1f\x7f]*\z/u',
                        message: sprintf('Your %s cannot contain tabs or other control characters.', strtolower($label)),
                    ),
                ],
                'attr' => [
                    'autocomplete' => $field === 'given_name' ? 'given-name' : 'family-name',
                    'maxlength' => 120,
                ],
            ]);
        }
    }

    private function addLegalConsentFields(FormBuilderInterface $form, bool $required = false): void
    {
        $available = $this->legalPolicies->isAvailable();
        $acknowledgementRequired = $required || $available;
        $form
            ->add('policy_acknowledged', CheckboxType::class, [
                'label' => false,
                'required' => $acknowledgementRequired,
                'disabled' => !$required && !$available,
                'constraints' => $acknowledgementRequired
                    ? [new Assert\IsTrue(message: 'You must agree to the Terms and Privacy Policy to continue.')]
                    : [],
            ])
            ->add('terms_policy_url', HiddenType::class, ['data' => $this->legalPolicies->termsUrl() ?? ''])
            ->add('privacy_policy_url', HiddenType::class, ['data' => $this->legalPolicies->privacyUrl() ?? '']);
    }

    private function addPasswordField(FormBuilderInterface $form, string $label): FormBuilderInterface
    {
        return $form->add('password', PasswordType::class, [
            'label' => $label,
            'help' => 'Use a strong password with at least 12 characters.',
            'constraints' => [
                new Assert\NotBlank(message: 'Enter a password.'),
                new Assert\Length(min: 12, minMessage: 'Your password must be at least 12 characters long.'),
                new Assert\PasswordStrength(minScore: Assert\PasswordStrength::STRENGTH_STRONG, message: 'Your password is too easy to guess. Security policy requires using a stronger password.'),
                new Assert\NotCompromisedPassword(
                    message: 'This password has appeared in a data breach. Please choose a different password.',
                ),
            ],
            'attr' => [
                'autocomplete' => 'new-password',
                'maxlength' => 1024,
                'aria-describedby' => 'form_password_errors',
            ],
        ]);
    }

    private function profileForm(string $displayName): FormInterface
    {
        return $this->createFormBuilder(
            ['display_name' => $displayName],
            [
                'csrf_token_id' => 'identity_profile',
                'action' => $this->generateUrl('browser_identity_account_update'),
            ],
        )
            ->add('display_name', TextType::class, [
                'label' => 'Display name',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter a display name.', normalizer: 'trim'),
                    new Assert\Length(max: 120, maxMessage: 'Display name must be 120 characters or fewer.'),
                ],
                'attr' => [
                    'autocomplete' => 'name',
                    'maxlength' => 120,
                    'aria-describedby' => 'form_display_name_errors',
                ],
            ])
            ->getForm();
    }

    private function emailForm(string $csrfTokenId): FormInterface
    {
        return $this->createFormBuilder([], ['csrf_token_id' => $csrfTokenId])
            ->add('email', EmailType::class, [
                'label' => 'Email address',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter an email address.'),
                    new Assert\Email(message: 'Enter a valid email address.'),
                    new Assert\Length(max: 254, maxMessage: 'Email address must be 254 characters or fewer.'),
                ],
                'attr' => [
                    'autocomplete' => 'email',
                    'maxlength' => 254,
                    'aria-describedby' => 'form_email_errors',
                ],
            ])
            ->getForm();
    }

    private function passwordForm(string $csrfTokenId): FormInterface
    {
        return $this->createFormBuilder([], ['csrf_token_id' => $csrfTokenId])
            ->add('password', PasswordType::class, [
                'label' => 'New password',
                'help' => 'Use a strong password with at least 12 characters.',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter a password.'),
                    new Assert\Regex(
                        pattern: '/\A[\s\S]{12,1024}\z/',
                        message: 'Use a strong password with at least 12 characters.',
                    ),
                    new Assert\NotCompromisedPassword(
                        message: 'This password has appeared in a data breach. Please choose a different password.',
                    ),
                ],
                'attr' => [
                    'autocomplete' => 'new-password',
                    'maxlength' => 1024,
                    'aria-describedby' => 'form_password_errors',
                ],
            ])
            ->getForm();
    }

    /** @return array{legal_policies_available: bool, terms_policy: ?LegalPolicy, privacy_policy: ?LegalPolicy, terms_policy_url: ?string, privacy_policy_url: ?string} */
    private function legalPolicyTemplateData(): array
    {
        return [
            'legal_policies_available' => $this->legalPolicies->isAvailable(),
            'terms_policy' => $this->legalPolicies->terms(),
            'privacy_policy' => $this->legalPolicies->privacy(),
            'terms_policy_url' => $this->legalPolicies->termsUrl(),
            'privacy_policy_url' => $this->legalPolicies->privacyUrl(),
        ];
    }

    /** @param array<string, mixed> $additional */
    private function renderLegalForm(
        string $template,
        FormInterface $form,
        bool $rateLimited,
        bool $stale = false,
        array $additional = [],
    ): Response {
        $response = $this->renderBrowserForm(
            $template,
            $form,
            $rateLimited,
            $this->legalPolicyTemplateData() + ['legal_policy_stale' => $stale] + $additional,
        );

        if (!$this->legalPolicies->isAvailable()) {
            $response->setStatusCode(Response::HTTP_SERVICE_UNAVAILABLE);
        } elseif ($stale) {
            $response->setStatusCode(Response::HTTP_CONFLICT);
        }

        return $response;
    }

    private function legalConsentAcknowledgement(FormInterface $form): LegalConsentAcknowledgement
    {
        if (!$this->legalPolicies->isAvailable()) {
            return new LegalConsentAcknowledgement(false, '', false, '');
        }

        $policyAcknowledged = $form->get('policy_acknowledged')->getData();

        if (!is_bool($policyAcknowledged)) {
            throw new \LogicException('A validated browser form did not contain a policy acknowledgement checkbox.');
        }

        return new LegalConsentAcknowledgement(
            $policyAcknowledged,
            $this->stringField($form, 'terms_policy_url'),
            $policyAcknowledged,
            $this->stringField($form, 'privacy_policy_url'),
        );
    }

    private function confirmationForm(string $csrfTokenId): FormInterface
    {
        return $this->createFormBuilder([], ['csrf_token_id' => $csrfTokenId])
            ->add('confirm', SubmitType::class, ['label' => 'Confirm'])
            ->getForm();
    }

    /** @param array<string, mixed> $additional */
    private function renderBrowserForm(
        string $template,
        FormInterface $form,
        bool $rateLimited,
        array $additional = [],
    ): Response {
        $response = $this->render($template, [
            'form' => $form->createView(),
            'rate_limited' => $rateLimited,
        ] + $additional);

        if ($rateLimited) {
            $response->setStatusCode(Response::HTTP_TOO_MANY_REQUESTS);
        } elseif ($form->isSubmitted() && !$form->isValid()) {
            $response->setStatusCode(Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        return $response;
    }

    /** @param list<string>|null $recoveryCodes */
    private function renderMfaEnrollment(
        ?TotpEnrollment $enrollment = null,
        ?array $recoveryCodes = null,
        ?string $error = null,
        bool $mfaEnabled = false,
        ?string $code = null,
    ): Response {
        $response = $this->render('identity/mfa_enrollment.html.twig', [
            'enrollment' => $enrollment,
            'qr_code_data_uri' => $enrollment === null
                ? null
                : (new SvgWriter())->write(new QrCode($enrollment->provisioningUri))->getDataUri(),
            'recovery_codes' => $recoveryCodes,
            'error' => $error,
            'submitted_code' => $code,
            'mfa_enabled' => $mfaEnabled,
            'start_csrf_token' => $mfaEnabled ? null : $this->csrfTokens->getToken('mfa_enrollment_start')->getValue(),
            'confirm_csrf_token' => $mfaEnabled ? null : $this->csrfTokens->getToken('mfa_enrollment_confirm')->getValue(),
            'remove_csrf_token' => $mfaEnabled ? $this->csrfTokens->getToken('mfa_remove')->getValue() : null,
        ]);
        $response->headers->set('Cache-Control', 'no-store, private');

        return $response;
    }

    private function assertMfaEnrollmentAvailable(LocalAccount $account): void
    {
        if (!$account->isActive() || $account->isTotpEnabled()) {
            throw $this->createAccessDeniedException('MFA enrollment is not available for this account.');
        }
    }

    private function assertCsrfToken(Request $request, string $tokenId): void
    {
        $token = $request->request->get('_csrf_token');
        if (!is_string($token) || !$this->csrfTokens->isTokenValid(new CsrfToken($tokenId, $token))) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }
    }

    private function isRateLimited(RateLimiterFactoryInterface $limiter, Request $request): bool
    {
        return !$limiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted();
    }

    private function hasValidCsrfToken(FormInterface $form): bool
    {
        foreach ($form->getErrors() as $error) {
            if ($error->getCause() instanceof CsrfToken) {
                return false;
            }
        }

        return true;
    }

    private function isTokenFormat(string $token): bool
    {
        return preg_match('/\A[a-f0-9]{64}\z/D', $token) === 1;
    }

    private function stringField(FormInterface $form, string $field): string
    {
        $value = $form->get($field)->getData();

        if (!is_string($value)) {
            throw new \LogicException('A validated browser form did not contain its required field.');
        }

        return $value;
    }
}
