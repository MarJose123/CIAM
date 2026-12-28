<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\IdentityAuditEvent;
use App\Entity\IdentityRecoveryCode;
use App\Entity\LocalAccount;
use App\Identity\AccountRecoveryService;
use App\Identity\AccountSessionService;
use App\Identity\AccountState;
use App\Identity\IdentityTokenManager;
use App\Identity\LegalPolicy;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\SecretCipher;
use App\Identity\TokenPurpose;
use App\Identity\TotpMfaService;
use App\Message\DeliverIdentityEmail;
use App\Message\RequestPasswordRecovery;
use App\MessageHandler\RequestPasswordRecoveryHandler;
use App\Security\PendingMfaSession;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Endroid\QrCode\QrCode;
use Endroid\QrCode\Writer\SvgWriter;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Workflow\Registry;

final class IdentityBrowserTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;
    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->client = static::createClient();
        $this->client->disableReboot();

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        PostgreSqlDatabaseCleaner::migrate($kernel);
        $this->entityManager = $this->service(EntityManagerInterface::class);
    }

    public function testRootRedirectsDirectlyToSignIn(): void
    {
        $this->client->request('GET', '/');

        self::assertResponseRedirects('/signin');

        $this->client->followRedirect();

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('form[data-email-first-signin]');
    }

    public function testSignedInUsersAreRedirectedFromGuestPagesToAccount(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-guest-pages-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long guest pages password',
        );
        $this->loginUser($this->client, $account);

        foreach (['/signin', '/login', '/register', '/recovery'] as $path) {
            $this->client->request('GET', $path);

            self::assertResponseRedirects('/account');
        }
    }

    public function testSignInRouteShowsEmailChangeControl(): void
    {
        $this->client->request('GET', '/signin');

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('form[data-email-first-signin]');
        self::assertSelectorExists('[data-signin-email-summary][hidden]');
        self::assertSelectorTextSame('button[data-signin-back]', 'Change');
    }

    public function testLegacySignInRoutesRedirectToCanonicalPaths(): void
    {
        $this->client->request('GET', '/login?next=https%3A%2F%2Fattacker.example');
        self::assertResponseRedirects('/signin', Response::HTTP_MOVED_PERMANENTLY);

        $this->client->request('GET', '/login/mfa');
        self::assertResponseRedirects('/signin/mfa', Response::HTTP_MOVED_PERMANENTLY);
    }

    public function testBrowserPagesExposeAccessibleResponsiveMarkup(): void
    {
        foreach (['/signin', '/register', '/recovery'] as $path) {
            $this->client->request('GET', $path);

            self::assertResponseIsSuccessful();
            self::assertSelectorExists('meta[name="referrer"][content="no-referrer"]');
            self::assertSelectorExists('meta[name="viewport"]');
            self::assertSelectorExists('main#main-content');
            self::assertSelectorExists('a.skip-link[href="#main-content"]');
            self::assertSelectorExists('body.min-h-screen');
            self::assertStringContainsString(
                'supports-[height:100dvh]:min-h-dvh',
                (string) $this->client->getCrawler()->filter('body')->attr('class'),
            );
            self::assertSelectorNotExists('footer');
            if ('/signin' === $path) {
                self::assertSelectorExists('main#main-content.grid.place-content-center');
            } else {
                self::assertSelectorNotExists('main#main-content.grid.place-content-center');
            }
            self::assertSelectorNotExists('header');
            self::assertSelectorNotExists('nav[aria-label="Main navigation"]');
            self::assertSelectorExists('link[rel="stylesheet"][href^="/build/app"]');
            self::assertSelectorNotExists('link[rel="stylesheet"][href="/styles/identity.css"]');
            self::assertSelectorExists('body.bg-background');
            self::assertSelectorExists(sprintf(
                'main#main-content [data-slot="card"].%s',
                '/signin' === $path ? 'rounded-2xl' : 'rounded-xl',
            ));
            self::assertSelectorExists('link[rel="icon"][type="image/svg+xml"][href="/favicon.svg"]');
        }

        $login = $this->client->request('GET', '/signin');
        self::assertSame('Email address', trim($login->filter('label[for="email"]')->text()));
        self::assertSame('username', $login->filter('#email')->attr('autocomplete'));
        self::assertSame('off', $login->filter('#email')->attr('autocorrect'));
        self::assertSame('none', $login->filter('#email')->attr('autocapitalize'));
        self::assertSame('false', $login->filter('#email')->attr('spellcheck'));
        self::assertSame('next', $login->filter('#email')->attr('enterkeyhint'));
        self::assertSame('current-password', $login->filter('#password')->attr('autocomplete'));
        self::assertSame('done', $login->filter('#password')->attr('enterkeyhint'));
        self::assertSelectorExists('#email.min-h-12');
        self::assertSelectorExists('form button.min-h-12');
        self::assertSelectorExists('form[data-email-first-signin][data-has-error="false"]');
        self::assertSelectorExists('[data-signin-next][type="button"][hidden]');
        self::assertSelectorNotExists('[data-signin-step="password"][hidden]');
        self::assertSelectorNotExists('[data-signin-submit][hidden]');
        self::assertSelectorExists('[data-signin-email-summary][hidden] button[data-signin-back][type="button"]');
        self::assertSelectorExists('[data-password-toggle][aria-controls="password"][aria-pressed="false"]');
        self::assertSelectorExists('script[src^="/build/app"]');
        self::assertSelectorExists('a.min-h-11[href="/recovery"]');
        self::assertSelectorExists('a.min-h-11[href="/register"]');
        self::assertSelectorExists('main#main-content [data-slot="card"].lg\\:grid-cols-\\[1\\.08fr_0\\.92fr\\]');
        self::assertSelectorExists('aside[aria-label="Secure access information"] svg[aria-hidden="true"]');
        $register = $this->client->request('GET', '/register');
        self::assertSelectorExists('main#main-content [data-slot="card"].max-w-2xl');
        self::assertSame('Email address', trim($register->filter('label[for="form_email"]')->text()));
        self::assertSame('Password', trim($register->filter('label[for="form_password"]')->text()));
        self::assertSelectorExists('#form_email.min-h-12');
        self::assertSelectorExists('#form_password.min-h-12');
        self::assertSelectorExists('[data-slot="field"]');
        self::assertSelectorExists('label[data-slot="field-label"][for="form_email"]');
        self::assertSelectorExists('#form_password_help[data-slot="field-description"]');
        self::assertSelectorExists('form[data-slot="form"]');
        self::assertSelectorExists('[data-password-toggle][aria-controls="form_password"][aria-pressed="false"]');
        self::assertSelectorTextContains('#form_password_help', 'Must be at least 12 characters long.');
        self::assertStringContainsString(
            'form_password_help',
            (string) $register->filter('#form_password')->attr('aria-describedby'),
        );
        self::assertSame('new-password', $register->filter('#form_password')->attr('autocomplete'));
        self::assertSame('First Name', trim($register->filter('label[for="form_given_name"]')->text()));
        self::assertSame('Last Name', trim($register->filter('label[for="form_family_name"]')->text()));
        self::assertCount(1, $register->filter('form input[type="checkbox"]'));
        self::assertSame(
            'I agree to the Terms and Privacy Policy',
            $register->filter('#form_policy_acknowledged')->attr('aria-label'),
        );
        self::assertSame('I agree to the Terms and Privacy Policy.', trim($register->filter('.policy-acknowledgement-text')->text()));
        self::assertSame('https://terms.example.test/policy', $register->filter('form a')->eq(0)->attr('href'));
        self::assertSame('https://privacy.example.test/policy', $register->filter('form a')->eq(1)->attr('href'));
        self::assertSame('Terms', trim($register->filter('form a')->eq(0)->text()));
        self::assertSame('Privacy Policy', trim($register->filter('form a')->eq(1)->text()));

        $consentTemplate = file_get_contents(dirname(__DIR__, 3).'/templates/oidc/consent.html.twig');
        self::assertIsString($consentTemplate);
        self::assertStringContainsString('Review access request', $consentTemplate);
        self::assertStringContainsString('Requesting OAuth client', $consentTemplate);
        self::assertStringContainsString('pending.parameters[\'redirect_uri\']', $consentTemplate);
        self::assertStringContainsString('scope_groups', $consentTemplate);
        self::assertStringContainsString('scope.id', $consentTemplate);
        self::assertStringContainsString('scope.description', $consentTemplate);
        self::assertStringNotContainsString('This application-specific permission is not documented', $consentTemplate);
        self::assertStringContainsString('name="_token"', $consentTemplate);
        self::assertStringContainsString('name="decision"', $consentTemplate);

        $favicon = file_get_contents(dirname(__DIR__, 3).'/public/favicon.svg');
        self::assertIsString($favicon);
        self::assertStringContainsString('<svg', $favicon);
    }

    public function testSignedInRootRedirectsToAccountWithAvatarHeader(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-navigation-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long navigation password',
        );
        $this->loginUser($this->client, $account);

        $this->client->request('GET', '/');

        self::assertResponseRedirects('/account');

        $this->client->followRedirect();
        self::assertResponseRedirects('/account/profile');

        $this->client->followRedirect();

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('button[aria-label="Open account menu"]');
        self::assertSelectorNotExists('nav[aria-label="Main navigation"]');
        self::assertSelectorTextSame('h1', 'Profile');
    }

    public function testRegistrationReturnsServiceUnavailableWithoutConfiguredPolicies(): void
    {
        static::getContainer()->set(
            LegalPolicyConfiguration::class,
            new LegalPolicyConfiguration('', ''),
        );
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);

        $crawler = $this->client->request('GET', '/register');

        self::assertResponseStatusCodeSame(Response::HTTP_SERVICE_UNAVAILABLE);
        self::assertStringNotContainsString(
            'Account creation is unavailable because approved policy content and versions are not configured.',
            $crawler->text(),
        );
        self::assertCount(1, $crawler->filter('form input[type="checkbox"]'));
        self::assertSelectorExists('form input[type="checkbox"][disabled]');
        self::assertSelectorExists('form button[type="submit"][disabled]');
        self::assertCount(0, $crawler->filter('form a'));
    }

    public function testExpiredAndConsumedRecoveryLinksDoNotShowTheResetForm(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-recovery-link-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long recovery-link password',
        );
        $clock = $this->service(ClockInterface::class);
        $tokens = $this->service(IdentityTokenManager::class);
        $expiredToken = $tokens->issue(
            $account,
            TokenPurpose::PasswordRecovery,
            $clock->now()->modify('-1 minute'),
        );
        $consumedToken = $tokens->issue(
            $account,
            TokenPurpose::PasswordRecovery,
            $clock->now()->modify('+10 minutes'),
        );
        $this->entityManager->flush();
        $tokens->consume($consumedToken, TokenPurpose::PasswordRecovery, $clock->now());

        foreach ([$expiredToken, $consumedToken] as $token) {
            $this->client->request('GET', '/recovery/reset/'.$token);

            self::assertResponseIsSuccessful();
            self::assertSelectorTextContains('main', 'This recovery link is invalid or has expired.');
            self::assertSelectorNotExists('input[type="password"]');
        }
    }

    public function testRegistrationValidationCsrfAndEmailVerificationJourney(): void
    {
        $email = sprintf('browser-signup-%s@example.test', bin2hex(random_bytes(6)));
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->client->setServerParameter('HTTP_HOST', 'localhost');
        $this->client->setServerParameter('HTTP_X_FORWARDED_HOST', 'attacker.example');
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);

        $crawler = $this->client->request('GET', '/register');
        $invalidForm = $crawler->selectButton('Create account')->form([
            'form[given_name]' => '   ',
            'form[family_name]' => str_repeat('F', 121),
            'form[email]' => 'not-an-email',
            'form[password]' => '',
        ]);
        $crawler = $this->client->submit($invalidForm);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorTextContains('#form_given_name_errors', 'Enter your first name.');
        self::assertSelectorTextContains('#form_family_name_errors', 'Last Name must be 120 characters or fewer.');
        self::assertSelectorTextContains('#form_email_errors', 'Enter a valid email address.');
        self::assertSelectorTextContains('#form_password_errors', 'Enter a password.');
        self::assertSelectorTextContains('#form_policy_acknowledged_errors', 'You must agree to the Terms and Privacy Policy');
        self::assertSelectorExists('#form_email_errors[data-slot="form-errors"][role="alert"]');
        self::assertSelectorExists('#form_email_errors #form_email_error1[data-slot="form-message"]');
        self::assertSelectorExists('div[data-slot="field"][data-invalid="true"] > #form_email_errors');
        self::assertSelectorExists('div[data-slot="field"][data-orientation="horizontal"][data-invalid="true"] > #form_policy_acknowledged_errors');
        self::assertSame('true', $crawler->filter('#form_email')->attr('aria-invalid'));
        self::assertSame('true', $crawler->filter('#form_password')->attr('aria-invalid'));
        self::assertSame('true', $crawler->filter('#form_policy_acknowledged')->attr('aria-invalid'));
        self::assertStringContainsString(
            'form_policy_acknowledged_errors',
            (string) $crawler->filter('#form_policy_acknowledged')->attr('aria-describedby'),
        );
        self::assertStringContainsString(
            'form_email_errors',
            (string) $crawler->filter('#form_email')->attr('aria-describedby'),
        );
        self::assertStringContainsString(
            'form_password_errors',
            (string) $crawler->filter('#form_password')->attr('aria-describedby'),
        );

        $this->client->request('POST', '/register', [
            'form' => [
                'email' => $email,
                'password' => 'a sufficiently long signup password',
            ],
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists('[data-slot="form-errors"][role="alert"]');

        $crawler = $this->client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Ada',
            'form[family_name]' => 'Lovelace',
            'form[email]' => $email,
            'form[password]' => 'a sufficiently long signup password',
        ] + $this->legalConsentFields());
        $this->client->submit($form);
        $payload = $this->identityEmailPayload();
        $html = $payload['html'] ?? null;
        $text = $payload['text'] ?? null;
        self::assertIsString($html);
        self::assertIsString($text);
        self::assertStringContainsString('/verify-email/', $html);
        self::assertStringContainsString($this->identityPublicBaseUrl().'/verify-email/', $text);
        self::assertStringNotContainsString('attacker.example', $html.$text);
        self::assertStringNotContainsString('/api/', $html.$text);
        $verifyPath = $this->emailPath($text);

        self::assertResponseRedirects('/register');
        $this->client->followRedirect();
        self::assertSelectorExists('[data-flash="success"][data-slot="alert"][role="status"][aria-atomic="true"]');
        self::assertSelectorTextSame('[data-flash="success"] [data-slot="alert-title"]', 'Success');
        self::assertSelectorTextSame(
            '[data-flash="success"] [data-slot="alert-description"]',
            'Registration request received. If an account can be registered, verification instructions will be sent. Email verification is required before sign-in.',
        );
        self::assertStringContainsString(
            'border-notice-success-border',
            (string) $this->client->getCrawler()->filter('[data-flash="success"]')->attr('class'),
        );
        self::assertStringContainsString(
            'max-w-2xl',
            (string) $this->client->getCrawler()->filter('[data-flash="success"]')->attr('class'),
        );

        $account = $this->service(EntityManagerInterface::class)
            ->getRepository(LocalAccount::class)
            ->findOneBy(['email' => $email]);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame(AccountState::PendingVerification, $account->getState());
        self::assertSame('Ada', $account->getGivenName());
        self::assertSame('Lovelace', $account->getFamilyName());
        self::assertSame('Ada Lovelace', $account->getDisplayName());
        $consent = $this->entityManager->getRepository(AccountLegalConsent::class)->findOneBy(['account' => $account]);
        self::assertInstanceOf(AccountLegalConsent::class, $consent);
        self::assertSame(hash('sha256', 'https://terms.example.test/policy'), $consent->getTermsPolicyIdentifier());
        self::assertSame(hash('sha256', 'https://privacy.example.test/policy'), $consent->getPrivacyPolicyIdentifier());
        self::assertNotContains('ROLE_SUPER_ADMIN', $account->getRoles());

        $crawler = $this->client->request('GET', $verifyPath);
        self::assertResponseIsSuccessful();
        $this->client->submit($crawler->selectButton('Confirm')->form());
        self::assertResponseRedirects('/signin');
        $this->client->followRedirect();
        self::assertSelectorExists('[data-flash="status"][role="status"]');
        self::assertSelectorTextSame('[data-flash="status"] [data-slot="alert-title"]', 'Status update');
        self::assertSelectorTextContains('[data-flash="status"] [data-slot="alert-description"]', 'If the verification link is valid');

        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame(AccountState::Active, $account->getState());
        self::assertNotContains('ROLE_SUPER_ADMIN', $account->getRoles());
    }

    public function testRegistrationNameValidationExplainsControlCharacters(): void
    {
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);

        $crawler = $this->client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => "Ada\tLovelace",
            'form[family_name]' => 'Byron',
            'form[email]' => sprintf('browser-control-%s@example.test', bin2hex(random_bytes(6))),
            'form[password]' => 'a sufficiently long registration password',
        ] + $this->legalConsentFields());
        $this->client->submit($form);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorTextContains(
            '#form_given_name_errors',
            'Your first name cannot contain tabs or other control characters.',
        );
    }

    public function testRegistrationFailsClosedWithoutConfiguredLegalPoliciesEvenWithAcknowledgement(): void
    {
        static::getContainer()->set(
            LegalPolicyConfiguration::class,
            new LegalPolicyConfiguration('', ''),
        );
        $email = sprintf('browser-signup-no-policies-%s@example.test', bin2hex(random_bytes(6)));
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);

        $crawler = $this->client->request('GET', '/register');
        self::assertResponseStatusCodeSame(Response::HTTP_SERVICE_UNAVAILABLE);
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Registration is temporarily unavailable');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'The required policy documents are unavailable');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Grace',
            'form[family_name]' => 'Hopper',
            'form[email]' => $email,
            'form[password]' => 'a sufficiently long signup password',
            'form[policy_acknowledged]' => '1',
        ]);
        $this->client->submit($form);

        self::assertResponseStatusCodeSame(Response::HTTP_SERVICE_UNAVAILABLE);
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
        self::assertSame(0, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));
    }

    public function testSelfSignupCannotSubmitSuperadminRole(): void
    {
        $email = sprintf('browser-role-escalation-%s@example.test', bin2hex(random_bytes(6)));
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);
        $crawler = $this->client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Role',
            'form[family_name]' => 'Attempt',
            'form[email]' => $email,
            'form[password]' => 'a sufficiently long signup password',
        ] + $this->legalConsentFields());
        $values = $form->getPhpValues();
        $values['form']['roles'] = ['ROLE_SUPER_ADMIN'];
        $this->client->request('POST', '/register', $values);

        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
    }

    public function testInvalidRegistrationCsrfDoesNotConsumeIpQuota(): void
    {
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);

        $this->client->request('POST', '/register', [
            'form' => [
                'email' => 'csrf-quota@example.test',
                'password' => 'a sufficiently long signup password',
            ],
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);

        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $accepted = 0;

        for ($attempt = 0; $attempt < 5; ++$attempt) {
            if ($limiter->create($remoteAddress)->consume()->isAccepted()) {
                ++$accepted;
            }
        }

        self::assertSame(5, $accepted);
    }

    public function testInvitationAcceptanceUsesBrowserFormAndLifecycle(): void
    {
        $account = new LocalAccount(sprintf('browser-invitation-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $workflow = $this->service(Registry::class)->get($account, 'identity_account');
        $workflow->apply($account, 'admin_invite');
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        $token = $this->service(IdentityTokenManager::class)->issue(
            $account,
            TokenPurpose::Invitation,
            $this->service(ClockInterface::class)->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();

        $crawler = $this->client->request('GET', '/invitation/accept/'.$token);
        self::assertResponseIsSuccessful();
        self::assertCount(1, $crawler->filter('form input[type="checkbox"]'));
        self::assertSame('https://terms.example.test/policy', $crawler->filter('form a')->eq(0)->attr('href'));
        self::assertSame('https://privacy.example.test/policy', $crawler->filter('form a')->eq(1)->attr('href'));
        self::assertSame('Terms', trim($crawler->filter('form a')->eq(0)->text()));
        self::assertSame('Privacy Policy', trim($crawler->filter('form a')->eq(1)->text()));
        self::assertSelectorTextContains('#form_password_help', 'Use a strong password with at least 12 characters.');
        self::assertStringContainsString(
            'form_password_help',
            (string) $crawler->filter('#form_password')->attr('aria-describedby'),
        );
        self::assertSame('new-password', $crawler->filter('#form_password')->attr('autocomplete'));
        $invalidForm = $crawler->selectButton('Accept invitation')->form([
            'form[given_name]' => 'Invited',
            'form[family_name]' => 'Person',
            'form[password]' => 'shortpass12',
        ] + $this->legalConsentFields());
        $this->client->submit($invalidForm);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorTextContains(
            '#form_password_errors',
            'Your password must be at least 12 characters long.',
        );

        $crawler = $this->client->request('GET', '/invitation/accept/'.$token);
        self::assertResponseIsSuccessful();
        $form = $crawler->selectButton('Accept invitation')->form([
            'form[given_name]' => 'Invited',
            'form[family_name]' => 'Person',
            'form[password]' => 'a sufficiently long invited password',
        ] + $this->legalConsentFields());
        $this->client->submit($form);

        self::assertResponseRedirects('/signin');
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame(AccountState::Active, $account->getState());
        self::assertSame('Invited', $account->getGivenName());
        self::assertSame('Person', $account->getFamilyName());
        self::assertSame('Invited Person', $account->getDisplayName());
        self::assertInstanceOf(AccountLegalConsent::class, $this->entityManager
            ->getRepository(AccountLegalConsent::class)
            ->findOneBy(['account' => $account]));
        self::assertTrue($this->service(UserPasswordHasherInterface::class)->isPasswordValid(
            $account,
            'a sufficiently long invited password',
        ));
        self::assertNull($this->service(IdentityTokenManager::class)->consume(
            $token,
            TokenPurpose::Invitation,
            $this->service(ClockInterface::class)->now(),
        ));
    }

    public function testRecoveryRequestIsGenericAndCompletesThroughBrowserReset(): void
    {
        $email = sprintf('browser-recovery-%s@example.test', bin2hex(random_bytes(6)));
        $account = $this->createActiveAccount($email, 'an existing recovery password');
        $remoteAddress = sprintf('203.0.113.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_recovery', $remoteAddress);

        $unknownRequest = $this->submitRecoveryRequest('missing-'.$email);
        $knownRequest = $this->submitRecoveryRequest($email);
        self::assertSame($unknownRequest['response'], $knownRequest['response']);
        $recoveryMessage = $knownRequest['message'];
        $sentMessageTypes = array_map(
            static fn ($envelope): string => get_debug_type($envelope->getMessage()),
            $this->transport()->getSent(),
        );
        self::assertInstanceOf(
            RequestPasswordRecovery::class,
            $recoveryMessage,
            'Queued message types: '.implode(', ', $sentMessageTypes),
        );
        self::assertStringNotContainsString($email, serialize($recoveryMessage));
        $this->service(RequestPasswordRecoveryHandler::class)($recoveryMessage);

        $payload = $this->identityEmailPayload();
        $html = $payload['html'] ?? null;
        $text = $payload['text'] ?? null;
        self::assertIsString($html);
        self::assertIsString($text);
        self::assertStringContainsString('/recovery/reset/', $html);
        self::assertStringContainsString($this->identityPublicBaseUrl().'/recovery/reset/', $text);
        self::assertStringNotContainsString('/api/', $html.$text);

        $crawler = $this->client->request('GET', $this->emailPath($text));
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#form_password_help', 'Use a strong password with at least 12 characters.');
        self::assertStringContainsString(
            'form_password_help',
            (string) $crawler->filter('#form_password')->attr('aria-describedby'),
        );
        self::assertSame('new-password', $crawler->filter('#form_password')->attr('autocomplete'));
        $form = $crawler->selectButton('Reset password')->form([
            'form[password]' => 'a new and stronger recovery password',
        ]);
        $this->client->submit($form);

        self::assertResponseRedirects('/signin');
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertTrue($this->service(UserPasswordHasherInterface::class)->isPasswordValid(
            $account,
            'a new and stronger recovery password',
        ));
    }

    public function testPasswordlessAccountCanEnrollPasswordThroughVerifiedEmailRecovery(): void
    {
        $email = sprintf('browser-passwordless-recovery-%s@example.test', bin2hex(random_bytes(6)));
        $account = $this->createActiveAccount($email, null);
        self::assertNull($account->getPassword());
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $remoteAddress = sprintf('203.0.113.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_recovery', $remoteAddress);

        $unknownRequest = $this->submitRecoveryRequest('missing-'.$email);
        $knownRequest = $this->submitRecoveryRequest($email);
        self::assertSame($unknownRequest['response'], $knownRequest['response']);
        $this->service(RequestPasswordRecoveryHandler::class)($knownRequest['message']);

        $payload = $this->identityEmailPayload();
        $text = $payload['text'] ?? null;
        self::assertIsString($text);
        $crawler = $this->client->request('GET', $this->emailPath($text));
        self::assertResponseIsSuccessful();
        $form = $crawler->selectButton('Reset password')->form([
            'form[password]' => 'a recovered password for a social account',
        ]);
        $this->client->submit($form);

        self::assertResponseRedirects('/signin');
        $this->entityManager->clear();
        $account = $this->entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertTrue($this->service(UserPasswordHasherInterface::class)->isPasswordValid(
            $account,
            'a recovered password for a social account',
        ));
    }

    public function testUncheckedAndStaleSignupConsentAreRejected(): void
    {
        $email = sprintf('browser-consent-%s@example.test', bin2hex(random_bytes(6)));
        $crawler = $this->client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Consent',
            'form[family_name]' => 'Person',
            'form[email]' => $email,
            'form[password]' => 'a sufficiently long signup password',
        ]);
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists('[data-slot="form-errors"][role="alert"]');
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
        self::assertSame(0, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));

        $crawler = $this->client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Consent',
            'form[family_name]' => 'Person',
            'form[email]' => $email,
            'form[password]' => 'a sufficiently long signup password',
        ] + $this->legalConsentFields(termsUrl: 'https://terms.example.test/old-policy'));
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(409);
        self::assertSelectorExists('[data-slot="alert"][role="alert"] [data-slot="alert-title"]');
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Policies have changed');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'Review the current Terms and Privacy Policy');
        self::assertSelectorTextContains('[role="alert"]', 'Policies have changed');
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
        self::assertSame(0, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));
    }

    public function testUrlOnlyPolicyConfigurationEnablesRegistrationAndRedirectsPolicyPages(): void
    {
        static::getContainer()->set(LegalPolicyConfiguration::class, new LegalPolicyConfiguration(
            'https://example.invalid/terms',
            'https://example.invalid/privacy',
        ));

        $this->client->request('GET', '/terms');
        self::assertResponseRedirects('https://example.invalid/terms');
        $this->client->request('GET', '/privacy');
        self::assertResponseRedirects('https://example.invalid/privacy');

        $crawler = $this->client->request('GET', '/register');
        self::assertResponseIsSuccessful();
        self::assertSame('https://example.invalid/terms', $this->client->getCrawler()->filter('form a')->eq(0)->attr('href'));
        self::assertSame('https://example.invalid/privacy', $this->client->getCrawler()->filter('form a')->eq(1)->attr('href'));
        self::assertCount(1, $crawler->filter('form input[type="checkbox"]'));
        self::assertSelectorNotExists('form button[type="submit"][disabled]');
    }

    public function testInvalidPolicyUrlsUseSafePlaceholdersWhenPoliciesAreUnavailable(): void
    {
        static::getContainer()->set(LegalPolicyConfiguration::class, new LegalPolicyConfiguration(
            'javascript:alert(1)',
            '/privacy',
        ));

        foreach (['/terms', '/privacy'] as $path) {
            $this->client->request('GET', $path);

            self::assertResponseIsSuccessful();
            self::assertSelectorTextContains('[role="status"]', 'valid');
            self::assertStringNotContainsString('javascript:alert(1)', (string) $this->client->getResponse()->getContent());
        }

        $crawler = $this->client->request('GET', '/register');

        self::assertResponseStatusCodeSame(Response::HTTP_SERVICE_UNAVAILABLE);
        self::assertCount(1, $crawler->filter('form input[type="checkbox"]'));
        self::assertSelectorNotExists('[role="note"]');
        self::assertStringNotContainsString('javascript:alert(1)', (string) $this->client->getResponse()->getContent());
        self::assertCount(0, $crawler->filter('form a'));
        self::assertSelectorExists('form button[type="submit"][disabled]');
    }

    public function testLegalPolicyPagesRedirectToConfiguredUrls(): void
    {
        static::getContainer()->set(LegalPolicyConfiguration::class, new LegalPolicyConfiguration(
            'https://terms.example.test/policy',
            'https://privacy.example.test/policy',
        ));

        foreach ([
            '/terms' => 'https://terms.example.test/policy',
            '/privacy' => 'https://privacy.example.test/policy',
        ] as $path => $url) {
            $this->client->request('GET', $path);

            self::assertResponseRedirects($url);
        }
    }

    public function testLegalPolicyUrlsAreAvailableToRegistrationRendering(): void
    {
        $this->client->request('GET', '/register');

        self::assertResponseIsSuccessful();
        $policies = $this->service(LegalPolicyConfiguration::class);
        $terms = $policies->terms();
        $privacy = $policies->privacy();
        self::assertInstanceOf(LegalPolicy::class, $terms);
        self::assertInstanceOf(LegalPolicy::class, $privacy);
        self::assertSame('https://terms.example.test/policy', $terms->url);
        self::assertSame('https://privacy.example.test/policy', $privacy->url);
    }

    public function testHttpAndHttpsPolicyUrlsAreAccepted(): void
    {
        $policies = new LegalPolicyConfiguration(
            'https://terms.example.test/policy',
            'http://privacy.example.test/policy',
        );

        self::assertTrue($policies->isAvailable());
        self::assertSame('https://terms.example.test/policy', $policies->terms()?->url);

        self::assertSame('http://privacy.example.test/policy', $policies->privacy()?->url);
    }

    public function testLoginRejectsInvalidPendingAndDisabledAccountsWithGenericErrors(): void
    {
        $valid = $this->createActiveAccount(
            sprintf('browser-login-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long correct password',
        );
        $pending = new LocalAccount(sprintf('browser-pending-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $pending);
        $pending->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($pending, 'a sufficiently long correct password'));
        $disabled = new LocalAccount(sprintf('browser-disabled-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $disabled);
        $disabled->setWorkflowState(AccountState::Disabled->value);
        $disabled->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($disabled, 'a sufficiently long correct password'));
        $this->entityManager->persist($pending);
        $this->entityManager->persist($disabled);
        $this->entityManager->flush();

        $this->postLogin($valid->getEmail(), 'incorrect password');
        self::assertResponseRedirects('/signin');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[data-slot="alert"][role="alert"]', 'Sign-in unsuccessful Check your email address and password, then try again.');

        foreach ([$pending, $disabled] as $account) {
            $this->postLogin($account->getEmail(), 'a sufficiently long correct password');
            self::assertResponseRedirects('/signin');
            $this->client->followRedirect();
            self::assertSelectorTextContains('[data-slot="alert"][role="alert"]', 'Sign-in unsuccessful Check your email address and password, then try again.');
        }

        $this->client->request('GET', '/signin');
        self::assertSelectorExists('input[name="_csrf_token"]');
    }

    public function testLoginRateLimitAppliesAcrossDifferentEmailAddresses(): void
    {
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);

        for ($attempt = 0; $attempt < 10; ++$attempt) {
            $this->postLogin(
                sprintf('browser-ip-limit-%d-%s@example.test', $attempt, bin2hex(random_bytes(6))),
                'incorrect password',
            );
            self::assertResponseRedirects('/signin');
        }

        $this->postLogin(sprintf('browser-ip-limit-final-%s@example.test', bin2hex(random_bytes(6))), 'incorrect password');
        self::assertResponseRedirects('/signin');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[data-slot="alert"][role="alert"]', 'Sign-in unsuccessful Check your email address and password, then try again.');

        $limiter = static::getContainer()->get('limiter.identity_authentication_ip');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        self::assertFalse($limiter->create($remoteAddress)->consume()->isAccepted());
    }

    public function testLoginRejectsOversizedEmailAndPasswordBeforeAuthenticating(): void
    {
        $password = 'a sufficiently long boundary password';
        $email = sprintf('browser-login-boundary-%s@example.test', bin2hex(random_bytes(6)));
        $oversizedEmail = str_repeat('a', 242).'@example.test';
        $account = $this->createActiveAccount($email, $password);
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $oversizedEmail));

        $this->postLogin($oversizedEmail, $password);
        self::assertResponseRedirects('/signin');

        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));
        for ($attempt = 0; $attempt < 10; ++$attempt) {
            $this->postLogin($email, str_repeat('x', 1025));
            self::assertResponseRedirects('/signin');
        }

        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));
        $this->postLogin($account->getEmail(), $password);
        self::assertResponseRedirects('/');
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();
    }

    public function testStandardLoginRedirectDropsHostFromAbsoluteTargetPath(): void
    {
        $email = sprintf('browser-target-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long target password';
        $account = $this->createActiveAccount($email, $password);
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));

        $this->client->request('GET', '/account?tab=settings');
        self::assertResponseRedirects('/signin');
        $crawler = $this->client->followRedirect();
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $session = $this->client->getRequest()->getSession();
        $session->set('_security_main.target_path', 'https://attacker.example/account?tab=settings');
        $session->save();

        $this->client->request('POST', '/signin', [
            'email' => $account->getEmail(),
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);

        self::assertSame('/account?tab=settings', $this->client->getResponse()->headers->get('Location'));
    }

    public function testLoginUsesSafeTargetPathAndMfaDoesNotAuthenticateBeforeVerification(): void
    {
        $plainPassword = 'a sufficiently long MFA password';
        $secret = TOTP::create(clock: $this->service(ClockInterface::class))->getSecret();
        $account = $this->createActiveAccount(
            sprintf('browser-mfa-%s@example.test', bin2hex(random_bytes(6))),
            $plainPassword,
        );
        $account->setTotpSecret($this->service(SecretCipher::class)->encrypt($secret));
        $account->setTotpEnabled(true);
        $this->entityManager->flush();
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $account->getEmail()));
        $this->resetLimiter('limiter.identity_mfa', (string) $account->getId());
        $successfulAuditsBefore = $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.authentication_succeeded',
        ]);

        $this->client->request('GET', '/account?tab=settings');
        self::assertResponseRedirects('/signin');
        $crawler = $this->client->followRedirect();
        $initialSessionId = $this->client->getRequest()->getSession()->getId();
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/signin?next=https%3A%2F%2Fattacker.example', [
            'email' => $account->getEmail(),
            'password' => $plainPassword,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/signin/mfa');
        self::assertSame($successfulAuditsBefore, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.authentication_succeeded',
        ]));
        $pendingSession = $this->client->getRequest()->getSession();
        self::assertNotSame($initialSessionId, $pendingSession->getId());
        self::assertArrayNotHasKey('_security_main', $pendingSession->all());
        self::assertSame($account->getId(), $this->service(PendingMfaSession::class)->accountId($pendingSession));

        $crawler = $this->client->request('GET', '/signin/mfa');
        self::assertResponseIsSuccessful();
        self::assertSame('numeric', $crawler->filter('#otp-code')->attr('inputmode'));
        self::assertSame('one-time-code', $crawler->filter('#otp-code')->attr('autocomplete'));
        self::assertSame('[0-9]{6}', $crawler->filter('#otp-code')->attr('pattern'));
        self::assertSame('6', $crawler->filter('#otp-code')->attr('maxlength'));
        self::assertSame('Authenticator app code', trim($crawler->filter('label[for="otp-code"]')->text()));
        self::assertSame('recovery_code', $crawler->filter('#recovery-code-input')->attr('name'));
        self::assertSame('Recovery code', trim($crawler->filter('label[for="recovery-code-input"]')->text()));
        self::assertSelectorExists('a[href="#recovery-code-input"]');

        $pending = $pendingSession->get(PendingMfaSession::KEY);
        self::assertIsArray($pending);
        self::assertSame(['account_id', 'security_version', 'expires_at'], array_keys($pending));
        $pending['expires_at'] = $this->service(ClockInterface::class)->now()->getTimestamp() - 1;
        $pendingSession->set(PendingMfaSession::KEY, $pending);
        $pendingSession->save();
        $this->client->request('GET', '/signin/mfa');
        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey(PendingMfaSession::KEY, $this->client->getRequest()->getSession()->all());

        $crawler = $this->client->followRedirect();
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin', [
            'email' => $account->getEmail(),
            'password' => $plainPassword,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/signin/mfa');

        $this->client->request('POST', '/signin/mfa', ['otp_code' => 'not-a-code', '_csrf_token' => 'invalid']);
        self::assertResponseRedirects('/signin/mfa');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());

        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('[data-flash="error"][role="alert"]', 'We could not verify your sign-in');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin/mfa', ['otp_code' => 'not-a-code', '_csrf_token' => $csrfToken]);
        self::assertResponseRedirects('/signin/mfa');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());

        $crawler = $this->client->followRedirect();
        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $crawler = $this->client->request('GET', '/signin/mfa');
            $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
            self::assertIsString($csrfToken);
            $this->client->request('POST', '/signin/mfa', [
                'otp_code' => str_repeat('1', 33),
                '_csrf_token' => $csrfToken,
            ]);
            self::assertResponseRedirects('/signin/mfa');
        }

        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $session = $this->client->getRequest()->getSession();
        $session->set('_security_main.target_path', 'https://attacker.example/account?tab=settings');
        $session->save();
        $code = TOTP::createFromSecret($secret, $this->service(ClockInterface::class))
            ->at(max(0, $this->service(ClockInterface::class)->now()->getTimestamp()));
        $this->client->request('POST', '/signin/mfa', ['otp_code' => $code, '_csrf_token' => $csrfToken]);

        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/account?tab=settings', $location);
        self::assertSame('/account', parse_url($location, PHP_URL_PATH));
        self::assertSame('tab=settings', parse_url($location, PHP_URL_QUERY));
        self::assertArrayNotHasKey(PendingMfaSession::KEY, $this->client->getRequest()->getSession()->all());
        self::assertSame($successfulAuditsBefore + 1, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.authentication_succeeded',
        ]));
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();

        $serializedSession = serialize($this->client->getRequest()->getSession()->all());
        self::assertStringNotContainsString((string) $account->getPassword(), $serializedSession);
        self::assertStringNotContainsString((string) $account->getTotpSecret(), $serializedSession);
        self::assertStringNotContainsString($secret, $serializedSession);
    }

    public function testMfaChallengeAcceptsRecoveryCodeAndRejectsMissingOrAmbiguousCodes(): void
    {
        $email = sprintf('browser-mfa-recovery-challenge-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long MFA recovery challenge password';
        $account = $this->createActiveAccount($email, $password);
        $mfa = $this->service(TotpMfaService::class);
        $clock = $this->service(ClockInterface::class);
        $enrollment = $mfa->beginEnrollment($account);
        $totp = TOTP::createFromSecret($enrollment->secret, $clock);
        $timestamp = max(0, $clock->now()->getTimestamp());
        $recoveryCodes = $mfa->confirmEnrollment($account, $totp->at($timestamp));
        self::assertNotNull($recoveryCodes);

        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $remoteAddress = sprintf('192.0.2.%d', random_int(10, 240));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);

        $crawler = $this->client->request('GET', '/signin');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin', [
            'email' => $email,
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/signin/mfa');

        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin/mfa', ['_csrf_token' => $csrfToken]);
        self::assertResponseRedirects('/signin/mfa');

        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $otpCode = $totp->at(max(0, $timestamp + $totp->getPeriod()));
        $this->client->request('POST', '/signin/mfa', [
            'otp_code' => $otpCode,
            'recovery_code' => $recoveryCodes[0],
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/signin/mfa');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());

        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin/mfa', [
            'recovery_code' => $recoveryCodes[0],
            '_csrf_token' => $csrfToken,
        ]);

        self::assertResponseRedirects('/');
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();
    }

    public function testMfaEnrollmentRequiresAuthenticationAndValidCsrfTokens(): void
    {
        $this->client->request('GET', '/account/mfa');
        self::assertResponseRedirects('/signin');

        $password = 'a sufficiently long enrollment password';
        $account = $this->createActiveAccount(
            sprintf('browser-enrollment-csrf-%s@example.test', bin2hex(random_bytes(6))),
            $password,
        );
        $this->signInForMfaEnrollment($account, $password);

        $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => 'invalid']);
        self::assertResponseStatusCodeSame(403);
        self::assertNull($account->getTotpSecret());
    }

    public function testGetOnMfaEnrollmentConfirmRedirectsWithoutChangingEnrollmentState(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-enrollment-confirm-get-%s@example.test', bin2hex(random_bytes(6))),
            null,
        );
        $this->loginUser($this->client, $account);
        $this->service(TotpMfaService::class)->beginEnrollment($account);
        $pendingSecret = $account->getTotpSecret();
        self::assertNotNull($pendingSecret);
        $lastTotpTimeStep = $account->getLastTotpTimeStep();
        $securityVersion = $account->getSecurityVersion();
        $enrollmentAuditCount = $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.mfa_enrollment_started',
        ]);

        $this->client->request('GET', '/account/mfa/confirm');

        self::assertResponseRedirects('/account/mfa');
        $this->entityManager->refresh($account);
        self::assertSame($pendingSecret, $account->getTotpSecret());
        self::assertFalse($account->isTotpEnabled());
        self::assertSame($lastTotpTimeStep, $account->getLastTotpTimeStep());
        self::assertSame($securityVersion, $account->getSecurityVersion());
        self::assertSame($enrollmentAuditCount, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.mfa_enrollment_started',
        ]));
    }

    public function testMfaEnrollmentConfirmsCodeAndDisplaysRecoveryCodesOnlyOnce(): void
    {
        $password = 'a sufficiently long enrollment password';
        $account = $this->createActiveAccount(
            sprintf('browser-enrollment-success-%s@example.test', bin2hex(random_bytes(6))),
            $password,
        );
        $this->signInForMfaEnrollment($account, $password);

        $this->client->request('GET', '/account/profile');
        self::assertSelectorExists('a[href="/account/mfa"]');
        $crawler = $this->client->request('GET', '/account/mfa');
        $startToken = $crawler->filter('form[action="/account/mfa/enroll"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($startToken);

        $crawler = $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => $startToken]);
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        $secret = $crawler->filter('#mfa-manual-secret code')->text();
        $uri = $crawler->filter('#mfa-provisioning-uri code')->text();
        self::assertStringStartsWith('otpauth://totp/', $uri);
        self::assertCount(1, $crawler->filter('#mfa-enrollment-qr-code'));
        $qrCodeDataUri = $crawler->filter('#mfa-enrollment-qr-code')->attr('src');
        self::assertIsString($qrCodeDataUri);
        self::assertSame((new SvgWriter())->write(new QrCode($uri))->getDataUri(), $qrCodeDataUri);
        self::assertSame(
            'QR code for adding this account to an authenticator app',
            $crawler->filter('#mfa-enrollment-qr-code')->attr('alt'),
        );
        if ($secret === '') {
            self::fail('The enrollment page did not expose a manual secret.');
        }
        $confirmToken = $crawler->filter('form[action="/account/mfa/confirm"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($confirmToken);
        self::assertSelectorExists('form[action="/account/mfa/confirm"][aria-labelledby="mfa-enrollment-confirm-title"][aria-describedby="mfa-enrollment-confirm-description"]');
        self::assertSelectorExists('form[action="/account/mfa/confirm"] h2#mfa-enrollment-confirm-title');
        self::assertSelectorNotExists('dialog#mfa-enrollment-confirm-dialog');
        self::assertSelectorNotExists('button[data-dialog-target="trigger"][aria-controls="mfa-enrollment-confirm-dialog"]');
        self::assertSelectorNotExists('form[action="/account/mfa/confirm"] button[type="button"]');
        self::assertSelectorExists('label[for="code"]');
        self::assertSelectorNotExists('input[name="current_password"]');
        self::assertStringNotContainsString('account password', strtolower((string) $this->client->getResponse()->getContent()));

        $clock = $this->service(ClockInterface::class);
        $code = TOTP::createFromSecret($secret, $clock)->at(max(0, $clock->now()->getTimestamp()));
        $account = $this->reloadAccount($account);
        $pendingSecret = $account->getTotpSecret();
        self::assertIsString($pendingSecret);
        $this->resetLimiter('limiter.identity_mfa', (string) $account->getId());

        $this->client->request('POST', '/account/mfa/confirm', [
            'code' => $code,
            '_csrf_token' => 'invalid',
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        $account = $this->reloadAccount($account);
        self::assertSame($pendingSecret, $account->getTotpSecret());
        self::assertFalse($account->isTotpEnabled());
        self::assertNull($account->getLastTotpTimeStep());
        self::assertSame(0, $this->entityManager->getRepository(IdentityRecoveryCode::class)->count(['account' => $account]));
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'account' => $account,
            'eventType' => 'account.mfa_enabled',
        ]));

        $crawler = $this->client->request('POST', '/account/mfa/confirm', [
            'code' => $code,
            '_csrf_token' => $confirmToken,
        ]);

        self::assertResponseIsSuccessful();
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSelectorTextContains('[role="status"]', 'Store these recovery codes securely');
        self::assertSelectorCount(10, 'ul[aria-label="One-time recovery codes"] li code');
        $displayedRecoveryCodes = $crawler->filter('ul[aria-label="One-time recovery codes"] li code')
            ->each(static fn (Crawler $code): string => $code->text());
        $downloadLink = $crawler->filter('a[download]');
        self::assertCount(1, $downloadLink);
        self::assertSame('mfa-recovery-codes.txt', $downloadLink->attr('download'));
        $downloadUri = $downloadLink->attr('href');
        self::assertIsString($downloadUri);
        $downloadDataUriPrefix = 'data:text/plain;charset=utf-8,';
        self::assertStringStartsWith($downloadDataUriPrefix, $downloadUri);
        self::assertSame(
            $displayedRecoveryCodes,
            explode("\n", rawurldecode(substr($downloadUri, strlen($downloadDataUriPrefix)))),
        );
        $firstRecoveryCode = $crawler->filter('ul[aria-label="One-time recovery codes"] li code')->first()->text();
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertTrue($account->isTotpEnabled());

        $this->client->request('POST', '/account/mfa/confirm', [
            'code' => $code,
            '_csrf_token' => $confirmToken,
        ]);
        self::assertResponseStatusCodeSame(403);
        self::assertStringNotContainsString($firstRecoveryCode, (string) $this->client->getResponse()->getContent());
    }

    public function testMfaEnrollmentRejectsInvalidCodesAndKeepsPendingEnrollmentAvailable(): void
    {
        $password = 'a sufficiently long enrollment password';
        $account = $this->createActiveAccount(
            sprintf('browser-enrollment-invalid-%s@example.test', bin2hex(random_bytes(6))),
            $password,
        );
        $this->signInForMfaEnrollment($account, $password);

        $crawler = $this->client->request('GET', '/account/mfa');
        $startToken = $crawler->filter('form[action="/account/mfa/enroll"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($startToken);
        $crawler = $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => $startToken]);
        self::assertResponseIsSuccessful();

        $secret = $crawler->filter('#mfa-manual-secret code')->text();
        if ($secret === '') {
            self::fail('The enrollment page did not expose a manual secret.');
        }
        $confirmToken = $crawler->filter('form[action="/account/mfa/confirm"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($confirmToken);
        $clock = $this->service(ClockInterface::class);
        $validCode = TOTP::createFromSecret($secret, $clock)->at(max(0, $clock->now()->getTimestamp()));
        $invalidCode = $validCode === '000000' ? '000001' : '000000';
        $account = $this->reloadAccount($account);
        $pendingSecret = $account->getTotpSecret();
        self::assertIsString($pendingSecret);

        $crawler = $this->client->request('POST', '/account/mfa/confirm', [
            'code' => $invalidCode,
            '_csrf_token' => $confirmToken,
        ]);
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('#code[aria-invalid="true"]');
        self::assertStringContainsString('code-error', (string) $crawler->filter('#code')->attr('aria-describedby'));
        self::assertSelectorTextContains('#code-error', 'We could not verify the code');
        self::assertStringContainsString($secret, (string) $this->client->getResponse()->getContent());
        $account = $this->reloadAccount($account);
        self::assertSame($pendingSecret, $account->getTotpSecret());
        self::assertFalse($account->isTotpEnabled());
        self::assertNull($account->getLastTotpTimeStep());
        self::assertSame(0, $this->entityManager->getRepository(IdentityRecoveryCode::class)->count(['account' => $account]));
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'account' => $account,
            'eventType' => 'account.mfa_enabled',
        ]));
    }

    public function testMfaEnabledAccountsCanViewStatusButCannotEnrollWhileDisabledAccountsAreDenied(): void
    {
        $enabled = $this->createActiveAccount(
            sprintf('browser-enrollment-enabled-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long enabled password',
        );
        $secret = TOTP::create(clock: $this->service(ClockInterface::class))->getSecret();
        $enabled->setTotpSecret($this->service(SecretCipher::class)->encrypt($secret));
        $enabled->setTotpEnabled(true);
        $this->entityManager->flush();

        $this->signInForMfaEnrollment($enabled, 'a sufficiently long enabled password');
        $this->client->request('GET', '/account/profile/edit');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('body', 'Multi-factor authentication is enabled');
        $this->client->request('GET', '/account/mfa');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('body', 'Multi-factor authentication is enabled');
        self::assertSelectorTextSame('h1', 'Multi-factor authentication');
        self::assertSelectorNotExists('input[name="form[display_name]"]');
        self::assertSelectorNotExists('form[action="/account/mfa/enroll"]');
        self::assertSelectorNotExists('form[action="/account/mfa/confirm"]');
        self::assertSelectorNotExists('#mfa-enrollment-qr-code, #mfa-provisioning-uri, #mfa-manual-secret');
        self::assertStringNotContainsString($secret, (string) $this->client->getResponse()->getContent());
        self::assertStringNotContainsString('otpauth://', (string) $this->client->getResponse()->getContent());

        $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => 'invalid']);
        self::assertResponseStatusCodeSame(403);

        $disabled = new LocalAccount(sprintf('browser-enrollment-disabled-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $disabled);
        $disabled->setWorkflowState(AccountState::Disabled->value);
        $this->entityManager->persist($disabled);
        $this->entityManager->flush();
        $this->loginUser($this->client, $disabled);
        $this->client->request('GET', '/account/mfa');
        self::assertResponseRedirects('/signin');
    }

    public function testAccountPageRequiresAuthentication(): void
    {
        $this->client->request('GET', '/account');

        self::assertResponseRedirects('/signin');
    }

    public function testAccountPagePrefillsTheCurrentDisplayName(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-profile-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long profile password',
        );
        $account->setDisplayName('Current display name');
        $this->entityManager->flush();
        $this->loginUser($this->client, $account);

        $crawler = $this->client->request('GET', '/account/profile/edit');

        self::assertResponseIsSuccessful();
        self::assertSame(
            'Current display name',
            $crawler->filter('input[name="form[display_name]"]')->attr('value'),
        );
        self::assertSelectorExists('input[name="form[_token]"]');
    }

    public function testAccountProfileUpdateChangesOnlyTheAuthenticatedAccount(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-profile-owner-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long profile owner password',
        );
        $account->setDisplayName('Original owner name');
        $otherAccount = $this->createActiveAccount(
            sprintf('browser-profile-other-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long other profile password',
        );
        $otherAccount->setDisplayName('Other account name');
        $this->entityManager->flush();
        $accountId = $account->getId();
        $otherAccountId = $otherAccount->getId();
        self::assertNotNull($accountId);
        self::assertNotNull($otherAccountId);
        $this->loginUser($this->client, $account);

        $crawler = $this->client->request('GET', '/account/profile/edit');
        $csrfToken = $crawler->filter('input[name="form[_token]"]')->attr('value');
        $newDisplayName = str_repeat('n', 120);
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/account?account_id='.$otherAccountId, [
            'form' => [
                'display_name' => $newDisplayName,
                '_token' => $csrfToken,
            ],
        ]);

        self::assertResponseRedirects('/account/profile/edit', Response::HTTP_SEE_OTHER);
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role="status"]', 'Your display name has been updated.');
        $this->entityManager->clear();
        $updatedAccount = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        $unchangedAccount = $this->entityManager->getRepository(LocalAccount::class)->find($otherAccountId);

        self::assertInstanceOf(LocalAccount::class, $updatedAccount);
        self::assertInstanceOf(LocalAccount::class, $unchangedAccount);
        self::assertSame($newDisplayName, $updatedAccount->getDisplayName());
        self::assertSame('Other account name', $unchangedAccount->getDisplayName());
    }

    public function testAccountProfileRejectsBlankAndOverlongDisplayNames(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-profile-validation-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long profile validation password',
        );
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->loginUser($this->client, $account);

        foreach ([
            ['', 'Enter a display name.'],
            [str_repeat('x', 121), 'Display name must be 120 characters or fewer.'],
        ] as [$invalidDisplayName, $expectedMessage]) {
            $crawler = $this->client->request('GET', '/account/profile/edit');
            $form = $crawler->selectButton('Save display name')->form([
                'form[display_name]' => $invalidDisplayName,
            ]);
            $this->client->submit($form);

            self::assertResponseIsSuccessful();
            self::assertSelectorExists('#form_display_name_errors[data-slot="form-errors"][role="alert"]');
            self::assertSelectorTextContains('#form_display_name_errors', $expectedMessage);
            self::assertSame('Original display name', $account->getDisplayName());
        }
    }

    public function testAccountProfileRejectsMissingCsrfToken(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-profile-csrf-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long profile csrf password',
        );
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->loginUser($this->client, $account);

        $this->client->request('POST', '/account', [
            'form' => ['display_name' => 'Attempted change'],
        ]);

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('[data-slot="alert"][role="alert"]');
        self::assertSame('Original display name', $account->getDisplayName());
    }

    public function testRecoveryResetInvalidatesPendingMfaChallenge(): void
    {
        $email = sprintf('browser-mfa-recovery-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long MFA recovery password';
        $secret = TOTP::create(clock: $this->service(ClockInterface::class))->getSecret();
        $account = $this->createActiveAccount($email, $password);
        $account->setTotpSecret($this->service(SecretCipher::class)->encrypt($secret));
        $account->setTotpEnabled(true);
        $this->entityManager->flush();
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);

        $crawler = $this->client->request('GET', '/signin');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin', [
            'email' => $email,
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/signin/mfa');
        $session = $this->client->getRequest()->getSession();
        $pending = $session->get(PendingMfaSession::KEY);
        self::assertIsArray($pending);
        self::assertSame(0, $pending['security_version']);

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        $token = $this->service(IdentityTokenManager::class)->issue(
            $account,
            TokenPurpose::PasswordRecovery,
            $this->service(ClockInterface::class)->now()->modify('+30 minutes'),
        );
        $this->entityManager->flush();
        self::assertTrue($this->service(AccountRecoveryService::class)->reset(
            $token,
            'a sufficiently long replacement MFA password',
        ));
        self::assertSame(1, $account->getSecurityVersion());

        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $code = TOTP::createFromSecret($secret, $this->service(ClockInterface::class))
            ->at(max(0, $this->service(ClockInterface::class)->now()->getTimestamp()));
        $this->client->request('POST', '/signin/mfa', ['otp_code' => $code, '_csrf_token' => $csrfToken]);

        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertArrayNotHasKey(PendingMfaSession::KEY, $this->client->getRequest()->getSession()->all());
    }

    public function testLoginCsrfFailureDoesNotAuthenticateOrClearPendingMfaChallenge(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-csrf-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long CSRF password',
        );

        $this->client->request('GET', '/signin');
        self::assertSelectorExists('input[name="_csrf_token"]');
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $pendingMfa = $this->service(PendingMfaSession::class);
        $session = $this->client->getRequest()->getSession();
        $session->set(PendingMfaSession::KEY, [
            'account_id' => $accountId,
            'security_version' => $account->getSecurityVersion(),
            'expires_at' => $this->service(ClockInterface::class)->now()->getTimestamp() + 300,
        ]);
        $session->save();
        $this->client->request('POST', '/signin', [
            'email' => $account->getEmail(),
            'password' => 'a sufficiently long CSRF password',
        ]);

        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertSame($accountId, $pendingMfa->accountId($this->client->getRequest()->getSession()));
        $this->client->followRedirect();
        self::assertSelectorTextContains('[data-slot="alert"][role="alert"]', 'Sign-in unsuccessful Check your email address and password, then try again.');
    }

    public function testPasswordRecoveryResetInvalidatesExistingAuthenticatedSession(): void
    {
        $email = sprintf('browser-session-recovery-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long original password';
        $account = $this->createActiveAccount($email, $password);
        $remoteAddress = sprintf('203.0.113.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $email));

        $this->postLogin($email, $password);
        self::assertResponseRedirects('/');
        $this->client->followRedirect();
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        $token = $this->service(IdentityTokenManager::class)->issue(
            $account,
            TokenPurpose::PasswordRecovery,
            $this->service(ClockInterface::class)->now()->modify('+30 minutes'),
        );
        $this->entityManager->flush();

        $crawler = $this->client->request('GET', '/recovery/reset/'.$token);
        $form = $crawler->selectButton('Reset password')->form([
            'form[password]' => 'a sufficiently long replacement password',
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects('/signin');

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame(1, $account->getSecurityVersion());

        $this->client->request('GET', '/account');
        self::assertResponseRedirects('/signin');
    }

    public function testNewTrackedSessionStoresPersistedSecurityVersionWhenAccountEntityIsStale(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-session-version-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long session version password',
        );
        $accountId = $account->getId();
        self::assertNotNull($accountId);

        $connection = $this->entityManager->getConnection();
        $connection->executeStatement(
            'UPDATE local_accounts SET security_version = 3 WHERE id = :accountId',
            ['accountId' => $accountId],
        );
        self::assertSame(0, $account->getSecurityVersion());

        self::assertTrue($this->service(AccountSessionService::class)->recordRequest(
            $account,
            'first-capture-'.bin2hex(random_bytes(16)),
            '',
            null,
        ));

        $persistedVersion = filter_var($connection->fetchOne(
            'SELECT security_version FROM account_sessions WHERE account_id = :accountId',
            ['accountId' => $accountId],
        ), FILTER_VALIDATE_INT);
        self::assertSame(3, $persistedVersion);
    }

    public function testTrackedSessionIsRevokedWhenPersistedSecurityVersionChanges(): void
    {
        $account = $this->createActiveAccount(
            sprintf('browser-session-version-change-%s@example.test', bin2hex(random_bytes(6))),
            'a sufficiently long session version password',
        );
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $sessionId = 'tracked-session-'.bin2hex(random_bytes(16));
        $sessions = $this->service(AccountSessionService::class);
        self::assertTrue($sessions->recordRequest($account, $sessionId, '', null));
        $connection = $this->entityManager->getConnection();
        $trackedSessionId = $connection->fetchOne(
            'SELECT id FROM account_sessions WHERE account_id = :accountId',
            ['accountId' => $accountId],
        );
        self::assertNotFalse($trackedSessionId);

        $account->incrementSecurityVersion();
        $this->entityManager->flush();

        self::assertFalse($sessions->recordRequest($account, $sessionId, '', null));
        self::assertNotNull($connection->fetchOne(
            'SELECT revoked_at FROM account_sessions WHERE id = :sessionId',
            ['sessionId' => $trackedSessionId],
        ));
    }

    private function postLogin(string $email, string $password): void
    {
        $crawler = $this->client->request('GET', '/signin');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/signin', [
            'email' => $email,
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);
    }

    private function signInForMfaEnrollment(LocalAccount $account, string $password): void
    {
        $remoteAddress = sprintf('203.0.113.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $account->getEmail()));

        $this->postLogin($account->getEmail(), $password);
        self::assertResponseRedirects();
        if ($account->isTotpEnabled()) {
            self::assertResponseRedirects('/signin/mfa');
            $crawler = $this->client->followRedirect();
            $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
            self::assertIsString($csrfToken);
            $encryptedSecret = $account->getTotpSecret();
            self::assertIsString($encryptedSecret);
            $secret = $this->service(SecretCipher::class)->decrypt($encryptedSecret);
            assert($secret !== '');
            $clock = $this->service(ClockInterface::class);
            $code = TOTP::createFromSecret($secret, $clock)->at(max(0, $clock->now()->getTimestamp()));
            $this->resetLimiter('limiter.identity_mfa', (string) $account->getId());
            $this->client->request('POST', '/signin/mfa', [
                'otp_code' => $code,
                '_csrf_token' => $csrfToken,
            ]);
            self::assertResponseRedirects();
        }
        for ($redirect = 0; $redirect < 3 && $this->client->getResponse()->isRedirect(); ++$redirect) {
            $this->client->followRedirect();
        }
        self::assertResponseIsSuccessful();

        $this->client->request('GET', '/account/mfa');
        self::assertResponseRedirects('/account/reauthenticate');
        $crawler = $this->client->followRedirect();
        $csrfToken = $crawler->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/account/reauthenticate', [
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/account/mfa');
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
    }

    /** @return array{response: string, message: RequestPasswordRecovery} */
    private function submitRecoveryRequest(string $email): array
    {
        $crawler = $this->client->request('GET', '/recovery');
        $form = $crawler->selectButton('Send recovery instructions')->form(['form[email]' => $email]);
        $this->client->submit($form);
        $recoveryMessage = null;

        foreach ($this->transport()->getSent() as $envelope) {
            $message = $envelope->getMessage();

            if ($message instanceof RequestPasswordRecovery) {
                $recoveryMessage = $message;
            }
        }

        self::assertInstanceOf(RequestPasswordRecovery::class, $recoveryMessage, 'No recovery message was queued.');
        self::assertResponseRedirects('/recovery');
        $crawler = $this->client->followRedirect();

        return [
            'response' => trim($crawler->filter('[role="status"]')->text()),
            'message' => $recoveryMessage,
        ];
    }

    private function createActiveAccount(string $email, ?string $password): LocalAccount
    {
        $account = new LocalAccount($email);
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        if ($password !== null) {
            $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($account, $password));
        }
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    private function reloadAccount(LocalAccount $account): LocalAccount
    {
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $persistedAccount = $this->entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $persistedAccount);

        return $persistedAccount;
    }

    private function resetLimiter(string $serviceId, string $key): void
    {
        $limiter = static::getContainer()->get($serviceId);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($key)->reset();
    }

    /** @return array<string, string> */
    private function legalConsentFields(?string $termsUrl = null): array
    {
        $policies = $this->service(LegalPolicyConfiguration::class);
        $terms = $policies->terms();
        $privacy = $policies->privacy();
        self::assertInstanceOf(LegalPolicy::class, $terms);
        self::assertInstanceOf(LegalPolicy::class, $privacy);

        return [
            'form[policy_acknowledged]' => '1',
            'form[terms_policy_url]' => $termsUrl ?? $terms->url,
            'form[privacy_policy_url]' => $privacy->url,
        ];
    }

    private function emailPath(string $body): string
    {
        self::assertSame(1, preg_match('~https?://\S+~', $body, $matches));

        if (!isset($matches[0])) {
            self::fail('No URL was found in the recovery email body.');
        }

        $path = parse_url($matches[0], PHP_URL_PATH);
        self::assertIsString($path);

        return $path;
    }

    private function identityPublicBaseUrl(): string
    {
        $baseUrl = $_SERVER['IDENTITY_PUBLIC_BASE_URL'] ?? $_ENV['IDENTITY_PUBLIC_BASE_URL'] ?? null;
        self::assertIsString($baseUrl);

        return rtrim($baseUrl, '/');
    }

    /** @return array<string, mixed> */
    private function identityEmailPayload(): array
    {
        foreach ($this->transport()->getSent() as $envelope) {
            $message = $envelope->getMessage();

            if ($message instanceof DeliverIdentityEmail) {
                $payload = json_decode($this->service(SecretCipher::class)->decrypt($message->ciphertext), true, flags: JSON_THROW_ON_ERROR);
                self::assertIsArray($payload);

                /* @var array<string, mixed> $payload */
                return $payload;
            }
        }

        self::fail('No encrypted identity email was queued.');
    }

    private function transport(): InMemoryTransport
    {
        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);

        return $transport;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $class
     *
     * @return T
     */
    private function service(string $class): object
    {
        $service = static::getContainer()->get($class);
        self::assertInstanceOf($class, $service);

        return $service;
    }
}
