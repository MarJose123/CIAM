<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\IdentityAuditEvent;
use App\Entity\IdentityToken;
use App\Entity\LocalAccount;
use App\Entity\SocialIdentity;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountState;
use App\Identity\LegalConsentAcknowledgement;
use App\Identity\LegalPolicy;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\SecretCipher;
use App\Identity\SocialProvider;
use App\Identity\SocialProviderConfiguration;
use App\Identity\WebAuthnAuthentication;
use App\Message\DeliverIdentityEmail;
use App\Repository\SocialIdentityRepository;
use App\Security\PendingMfaSession;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\FakeOAuth2Provider;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use KnpU\OAuth2ClientBundle\Client\ClientRegistry;
use KnpU\OAuth2ClientBundle\Client\OAuth2Client;
use League\OAuth2\Client\Provider\FacebookUser;
use League\OAuth2\Client\Provider\GithubResourceOwner;
use League\OAuth2\Client\Provider\GoogleUser;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use TheNetworg\OAuth2\Client\Provider\AzureResourceOwner;

final class SocialAuthenticationTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;
    private const PASSWORD = 'a sufficiently long social test password';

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
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));
        $this->entityManager = $this->service(EntityManagerInterface::class);

        $remoteAddress = sprintf('203.0.113.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_signup', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);
    }

    /** @param string $providerValue */
    #[DataProvider('providerConfigurationCases')]
    public function testDisabledAndIncompleteProvidersAreHiddenAndRejected(
        string $providerValue,
        bool $enabled,
        bool $incomplete,
    ): void {
        $provider = SocialProvider::from($providerValue);
        static::getContainer()->set(
            SocialProviderConfiguration::class,
            $this->configuration($provider, $enabled, $incomplete),
        );

        foreach (['/signin', '/register'] as $path) {
            $this->client->request('GET', $path);
            self::assertResponseIsSuccessful();
            self::assertSelectorNotExists(sprintf('form[action="/login/social/%s"]', $providerValue));
        }

        $this->client->request('POST', '/login/social/'.$providerValue);
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', '/login/social/'.$providerValue.'/callback?state=unknown&code=unused');
        self::assertResponseStatusCodeSame(404);
    }

    /** @return iterable<string, array{string, bool, bool}> */
    public static function providerConfigurationCases(): iterable
    {
        foreach (SocialProvider::cases() as $provider) {
            yield $provider->value.' disabled' => [$provider->value, false, false];
            yield $provider->value.' incomplete' => [$provider->value, true, true];
        }
    }

    #[DataProvider('configuredProviders')]
    public function testConfiguredProviderRegistrationUsesLocalVerificationWorkflow(string $providerValue): void
    {
        $provider = SocialProvider::from($providerValue);
        $suffix = bin2hex(random_bytes(6));
        $subject = match ($provider) {
            SocialProvider::Google => 'google-'.$suffix,
            SocialProvider::Facebook => 'facebook-'.$suffix,
            SocialProvider::Github => (string) random_int(10000000, 99999999),
            SocialProvider::Microsoft => 'object-'.$suffix,
        };
        $email = sprintf('%s-%s@Example.test', $providerValue, $suffix);
        $expectedSubject = $provider === SocialProvider::Microsoft ? 'tenant-id:'.strtolower($subject) : $subject;
        $this->configureProvider($provider, $this->owner($provider, $subject, $email, emailVerified: false));

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/register/social/complete');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => strtolower($email)]));
        $crawler = $this->client->followRedirect();
        if ($provider === SocialProvider::Github) {
            self::assertSame('', $crawler->filter('#form_given_name')->attr('value') ?? '');
            self::assertSame('', $crawler->filter('#form_family_name')->attr('value') ?? '');
        } else {
            self::assertSame($provider === SocialProvider::Microsoft ? 'Grace' : 'Ada', $crawler->filter('#form_given_name')->attr('value'));
            self::assertSame($provider === SocialProvider::Microsoft ? 'Hopper' : 'Lovelace', $crawler->filter('#form_family_name')->attr('value'));
        }
        $form = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => $provider === SocialProvider::Github ? 'GitHub' : ($provider === SocialProvider::Microsoft ? 'Grace' : 'Ada'),
            'form[family_name]' => $provider === SocialProvider::Github ? 'User' : ($provider === SocialProvider::Microsoft ? 'Hopper' : 'Lovelace'),
        ] + $this->legalConsentFields());
        $this->client->submit($form);
        self::assertResponseRedirects('/signin');
        $payload = $this->identityEmailPayload();
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('[role="status"]', 'verification link before signing in');

        $account = $this->entityManager->getRepository(LocalAccount::class)->findOneBy([
            'email' => strtolower($email),
        ]);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame(AccountState::PendingVerification, $account->getState());
        self::assertSame($provider === SocialProvider::Github ? 'GitHub' : ($provider === SocialProvider::Microsoft ? 'Grace' : 'Ada'), $account->getGivenName());
        self::assertSame($provider === SocialProvider::Github ? 'User' : ($provider === SocialProvider::Microsoft ? 'Hopper' : 'Lovelace'), $account->getFamilyName());
        self::assertSame($account->getGivenName().' '.$account->getFamilyName(), $account->getDisplayName());
        self::assertNull($account->getOrganizationOrNull());
        self::assertNotContains('ROLE_SUPER_ADMIN', $account->getRoles());
        self::assertNull($account->getPassword());
        self::assertInstanceOf(AccountLegalConsent::class, $this->entityManager
            ->getRepository(AccountLegalConsent::class)
            ->findOneBy(['account' => $account]));

        $identity = $this->service(SocialIdentityRepository::class)->findByProviderAndSubject($provider, $expectedSubject);
        self::assertInstanceOf(SocialIdentity::class, $identity);
        self::assertSame($account->getId(), $identity->getAccount()->getId());

        self::assertSame(strtolower($email), $payload['to'] ?? null);
        $text = $payload['text'] ?? null;
        self::assertIsString($text);
        $verifyPath = $this->emailPath($text);
        self::assertStringContainsString('/verify-email/', $verifyPath);

        $crawler = $this->client->request('GET', $verifyPath);
        self::assertResponseIsSuccessful();
        $this->client->submit($crawler->selectButton('Confirm')->form());
        self::assertResponseRedirects('/signin');
        $verifiedAccount = $this->service(EntityManagerInterface::class)->getRepository(LocalAccount::class)->findOneBy([
            'email' => strtolower($email),
        ]);
        self::assertInstanceOf(LocalAccount::class, $verifiedAccount);
        self::assertSame(AccountState::Active, $verifiedAccount->getState());
        $ownerOrganization = $verifiedAccount->getOrganization();
        self::assertSame($verifiedAccount->getFamilyName(), $ownerOrganization->getName());
        self::assertFalse($ownerOrganization->isDefault());
        self::assertSame($verifiedAccount->getId(), $ownerOrganization->getOwnerAccount()->getId());
        self::assertSame($ownerOrganization->getId(), $this->entityManager->getRepository(AccountLegalConsent::class)
            ->findOneBy(['account' => $verifiedAccount])?->getOrganization()?->getId());

        $session = serialize($this->client->getRequest()->getSession()->all());
        self::assertStringNotContainsString('fake-upstream-token-secret', $session);
        self::assertStringNotContainsString('fake-upstream-token-secret', (string) $this->client->getResponse()->getContent());
        self::assertSame([], array_filter(
            $this->entityManager->getRepository(IdentityAuditEvent::class)->findAll(),
            static fn (IdentityAuditEvent $event): bool => str_contains($event->getEventType(), 'fake-upstream-token-secret'),
        ));
    }

    public function testLocalRegistrationRejectsBlankFamilyNameWithoutCreatingAccountTokenOrConsent(): void
    {
        $email = sprintf('local-blank-family-%s@example.test', bin2hex(random_bytes(6)));
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $tokensBefore = $this->entityManager->getRepository(IdentityToken::class)->count([]);
        $consentsBefore = $this->entityManager->getRepository(AccountLegalConsent::class)->count([]);

        self::assertFalse($this->service(AccountLifecycleService::class)->register(
            $email,
            'a sufficiently long registration password',
            'Given',
            '   ',
            $this->legalConsentAcknowledgement(),
        ));

        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($tokensBefore, $this->entityManager->getRepository(IdentityToken::class)->count([]));
        self::assertSame($consentsBefore, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));
    }

    /** @param string $familyName */
    #[DataProvider('invalidSocialFamilyNames')]
    public function testSocialServiceRejectsMissingOrBlankFamilyNameWithoutCreatingEntities(string $familyName): void
    {
        $provider = SocialProvider::Google;
        $subject = 'invalid-family-'.bin2hex(random_bytes(6));
        $email = sprintf('social-invalid-family-%s@example.test', bin2hex(random_bytes(6)));
        $this->resetLimiter('limiter.identity_audit_failures', 'account.social_signup_rejected');
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);
        $tokensBefore = $this->entityManager->getRepository(IdentityToken::class)->count([]);
        $consentsBefore = $this->entityManager->getRepository(AccountLegalConsent::class)->count([]);

        self::assertNull($this->service(AccountLifecycleService::class)->registerFromSocial(
            $provider,
            $subject,
            $email,
            'Provider Given',
            $familyName,
            $this->legalConsentAcknowledgement(),
        ));

        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
        self::assertSame($tokensBefore, $this->entityManager->getRepository(IdentityToken::class)->count([]));
        self::assertSame($consentsBefore, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));

        $events = $this->entityManager->getRepository(IdentityAuditEvent::class)->findAll();
        self::assertCount(1, $events);
        self::assertSame('account.social_signup_rejected', $events[0]->getEventType());
        self::assertNull($events[0]->getAccount());
        self::assertStringNotContainsString($email, serialize($events[0]));
        self::assertStringNotContainsString('Provider Given', serialize($events[0]));
    }

    /** @return iterable<string, array{string}> */
    public static function invalidSocialFamilyNames(): iterable
    {
        yield 'missing family name' => [''];
        yield 'blank family name' => ['   '];
    }

    public function testSocialRegistrationRejectsBlankFamilyName(): void
    {
        $provider = SocialProvider::Github;
        $suffix = bin2hex(random_bytes(6));
        $subject = (string) random_int(10000000, 99999999);
        $email = sprintf('github-blank-family-%s@example.test', $suffix);
        $this->configureProvider($provider, $this->owner($provider, $subject, $email, emailVerified: false));

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);
        self::assertResponseRedirects('/register/social/complete');

        $crawler = $this->client->followRedirect();
        $form = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'GitHub',
            'form[family_name]' => '   ',
        ] + $this->legalConsentFields());
        $this->client->submit($form);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
    }

    public function testSocialRegistrationFailsClosedWithoutConfiguredLegalPolicies(): void
    {
        $provider = SocialProvider::Google;
        $suffix = bin2hex(random_bytes(6));
        $subject = 'google-'.$suffix;
        $email = sprintf('google-no-policies-%s@example.test', $suffix);
        $this->configureProvider($provider, $this->owner($provider, $subject, $email, emailVerified: false));
        static::getContainer()->set(
            LegalPolicyConfiguration::class,
            new LegalPolicyConfiguration('', ''),
        );

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);
        self::assertResponseRedirects('/register/social/complete');
        $crawler = $this->client->followRedirect();
        self::assertResponseStatusCodeSame(503);
        self::assertSelectorNotExists('[role="note"]');
        self::assertCount(1, $crawler->filter('form input[type="checkbox"]'));
        self::assertSelectorExists('form input[type="checkbox"][required]');
        self::assertCount(0, $crawler->filter('form a'));
        self::assertSelectorExists('button[type="submit"][disabled]');
        $form = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'Grace',
            'form[family_name]' => 'Hopper',
            'form[policy_acknowledged]' => '1',
        ]);
        $this->client->submit($form);

        self::assertResponseStatusCodeSame(503);
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));
        self::assertSame(0, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));
        self::assertNull($this->service(SocialIdentityRepository::class)->findByProviderAndSubject($provider, $subject));
    }

    /** @return iterable<string, array{string}> */
    public static function configuredProviders(): iterable
    {
        foreach (SocialProvider::cases() as $provider) {
            yield $provider->value => [$provider->value];
        }
    }

    public function testBadStateAndCancellationDoNotCreateAnAccountOrAuthenticatedSession(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'bad-state-'.bin2hex(random_bytes(6));
        $this->configureProvider($provider, $this->owner($provider, $subject, 'bad-state@example.test'));
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);
        $state = $this->startLogin($provider);

        $this->completeCallback($provider, 'incorrect-state');
        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());

        $this->completeCallback($provider, $state, ['error' => 'access_denied']);
        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());

        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
    }

    public function testSuccessfulStateCannotBeReplayedToCreateAnotherAccount(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'replay-'.bin2hex(random_bytes(6));
        $email = 'replay-'.bin2hex(random_bytes(6)).'@example.test';
        $this->configureProvider($provider, $this->owner($provider, $subject, $email));
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);
        $state = $this->startLogin($provider);

        $this->completeCallback($provider, $state);
        self::assertResponseRedirects('/register/social/complete');
        $this->submitSocialCompletion();
        self::assertResponseRedirects('/signin');
        self::assertSame($accountsBefore + 1, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore + 1, $this->entityManager->getRepository(SocialIdentity::class)->count([]));

        $this->completeCallback($provider, $state);
        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertSame($accountsBefore + 1, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore + 1, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
    }

    public function testSocialRegistrationRequiresCurrentConsentAndCannotReplayCompletion(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'consent-'.bin2hex(random_bytes(6));
        $email = 'social-consent-'.bin2hex(random_bytes(6)).'@example.test';
        $this->configureProvider($provider, $this->owner($provider, $subject, $email));
        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);
        self::assertResponseRedirects('/register/social/complete');
        $crawler = $this->client->followRedirect();

        $unchecked = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'Social',
            'form[family_name]' => 'Account',
        ]);
        $this->client->submit($unchecked);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists('div[data-slot="field"][data-orientation="horizontal"][data-invalid="true"] > #form_policy_acknowledged_errors[data-slot="form-errors"][role="alert"]');
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));

        $crawler = $this->client->request('GET', '/register/social/complete');
        $stale = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'Social',
            'form[family_name]' => 'Account',
        ] + $this->legalConsentFields(termsUrl: 'https://terms.example.test/old-policy'));
        $this->client->submit($stale);
        self::assertResponseStatusCodeSame(409);
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));

        $crawler = $this->client->request('GET', '/register/social/complete');
        $current = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'Social',
            'form[family_name]' => 'Account',
        ] + $this->legalConsentFields());
        $this->client->submit($current);
        self::assertResponseRedirects('/signin');
        self::assertInstanceOf(LocalAccount::class, $this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]));

        $this->client->request('GET', '/register/social/complete');
        self::assertResponseStatusCodeSame(400);
        self::assertSame(1, $this->entityManager->getRepository(LocalAccount::class)->count(['email' => $email]));
    }

    public function testProviderErrorDoesNotExposeUpstreamSecretOrCreateAnAccount(): void
    {
        $provider = SocialProvider::Google;
        $this->configureProvider(
            $provider,
            $this->owner($provider, 'provider-error-subject', 'provider-error@example.test'),
            'provider-response-secret',
        );
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);
        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/signin');
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('main', 'We could not complete social sign-in.');
        self::assertStringNotContainsString('provider-response-secret', (string) $crawler->html());
        self::assertStringNotContainsString('fake-upstream-token-secret', (string) $crawler->html());
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
    }

    public function testEmailCollisionDoesNotAutomaticallyLinkOrMergeAccounts(): void
    {
        $email = 'collision-'.bin2hex(random_bytes(6)).'@example.test';
        $existing = $this->createActiveAccount($email);
        $provider = SocialProvider::Google;
        $subject = 'collision-subject-'.bin2hex(random_bytes(6));
        $this->configureProvider($provider, $this->owner($provider, $subject, strtoupper($email)));

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/register/social/complete');
        $this->submitSocialCompletion();
        self::assertResponseRedirects('/signin');
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('main', 'We could not complete registration. Sign in to an existing account to link this provider.');
        $duplicate = $this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => strtolower($email)]);
        self::assertInstanceOf(LocalAccount::class, $duplicate);
        self::assertSame($existing->getId(), $duplicate->getId());
        self::assertNull($this->service(SocialIdentityRepository::class)->findByProviderAndSubject($provider, $subject));
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertStringNotContainsString($email, (string) $crawler->html());
    }

    public function testMissingProviderEmailDoesNotCreateAnAccount(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'missing-email-'.bin2hex(random_bytes(6));
        $this->configureProvider($provider, $this->owner($provider, $subject, null));
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/signin');
        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
    }

    public function testExplicitLinkingUsesProviderSubjectAndRejectsAnIdentityOwnedByAnotherAccount(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'linked-subject-'.bin2hex(random_bytes(6));
        $ownerAccount = $this->createActiveAccount('social-owner-'.bin2hex(random_bytes(6)).'@example.test');
        $currentAccount = $this->createActiveAccount('social-current-'.bin2hex(random_bytes(6)).'@example.test');
        $this->entityManager->persist(new SocialIdentity($provider, $subject, $ownerAccount));
        $this->entityManager->flush();
        $this->configureProvider($provider, $this->owner($provider, $subject, $currentAccount->getEmail()));
        $accountsBefore = $this->entityManager->getRepository(LocalAccount::class)->count([]);
        $identitiesBefore = $this->entityManager->getRepository(SocialIdentity::class)->count([]);
        $this->loginUser($this->client, $currentAccount);
        $this->completeExplicitPasswordStepUp();

        $state = $this->startLink($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/signin');
        self::assertSame($ownerAccount->getId(), $this->service(SocialIdentityRepository::class)
            ->findByProviderAndSubject($provider, $subject)?->getAccount()->getId());
        self::assertSame($accountsBefore, $this->entityManager->getRepository(LocalAccount::class)->count([]));
        self::assertSame($identitiesBefore, $this->entityManager->getRepository(SocialIdentity::class)->count([]));
    }

    public function testAuthenticatedCsrfProtectedLinkDoesNotUseEmailToSelectAccount(): void
    {
        $provider = SocialProvider::Google;
        $collisionEmail = 'link-collision-'.bin2hex(random_bytes(6)).'@example.test';
        $unrelatedAccount = $this->createActiveAccount($collisionEmail);
        $currentAccount = $this->createActiveAccount('link-target-'.bin2hex(random_bytes(6)).'@example.test');
        $subject = 'explicit-link-'.bin2hex(random_bytes(6));
        $this->configureProvider($provider, $this->owner($provider, $subject, $collisionEmail));
        $this->loginUser($this->client, $currentAccount);
        $this->completeExplicitPasswordStepUp();

        $state = $this->startLink($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/account');
        $identity = $this->service(SocialIdentityRepository::class)->findByProviderAndSubject($provider, $subject);
        self::assertInstanceOf(SocialIdentity::class, $identity);
        self::assertSame($currentAccount->getId(), $identity->getAccount()->getId());
        self::assertNotSame($unrelatedAccount->getId(), $identity->getAccount()->getId());
        self::assertSame($collisionEmail, $unrelatedAccount->getEmail());
    }

    public function testSocialMfaKeepsAuthorizationTargetUntilLocalMfaCompletes(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'mfa-subject-'.bin2hex(random_bytes(6));
        $account = $this->createActiveAccount('social-mfa-'.bin2hex(random_bytes(6)).'@example.test');
        $secret = TOTP::create(clock: $this->service(ClockInterface::class))->getSecret();
        $account->setTotpSecret($this->service(SecretCipher::class)->encrypt($secret));
        $account->setTotpEnabled(true);
        $this->entityManager->persist(new SocialIdentity($provider, $subject, $account));
        $this->entityManager->flush();
        $successfulAuditsBefore = $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]);
        $this->configureProvider($provider, $this->owner($provider, $subject, null));

        $crawler = $this->client->request('GET', '/signin');
        $session = $this->client->getRequest()->getSession();
        $session->set('_security.main.target_path', '/authorize?client_id=continuation-test');
        $session->save();
        $form = $crawler->filter('form[action="/login/social/google"]')->form();
        $this->client->submit($form);
        $state = $this->stateFromResponse();
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/signin/mfa');
        self::assertSame($successfulAuditsBefore, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]));
        $session = $this->client->getRequest()->getSession();
        self::assertArrayNotHasKey('_security_main', $session->all());
        self::assertSame($account->getId(), $this->service(PendingMfaSession::class)->accountId($session));

        $this->resetLimiter('limiter.identity_mfa', (string) $account->getId());
        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $code = TOTP::createFromSecret($secret, $this->service(ClockInterface::class))
            ->at(max(0, $this->service(ClockInterface::class)->now()->getTimestamp()));
        $this->client->request('POST', '/signin/mfa', ['otp_code' => $code, '_csrf_token' => $csrfToken]);

        self::assertSame('/authorize?client_id=continuation-test', $this->client->getResponse()->headers->get('Location'));
        self::assertSame($successfulAuditsBefore + 1, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]));
        self::assertNull($this->service(PendingMfaSession::class)->accountId(
            $this->client->getRequest()->getSession(),
        ));
    }

    public function testWebAuthnOnlyLinkedSocialAccountRequiresMfaAndAuditsAfterAssertion(): void
    {
        $provider = SocialProvider::Google;
        $subject = 'webauthn-only-'.bin2hex(random_bytes(6));
        $account = $this->createActiveAccount('social-webauthn-'.bin2hex(random_bytes(6)).'@example.test');
        $this->entityManager->persist(new SocialIdentity($provider, $subject, $account));
        $this->entityManager->flush();
        $this->setWebAuthnAuthentication(hasCredentials: true, assertionValid: true);
        $successfulAuditsBefore = $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]);
        $this->configureProvider($provider, $this->owner($provider, $subject, null));

        $state = $this->startLogin($provider);
        $this->completeCallback($provider, $state);

        self::assertResponseRedirects('/signin/mfa');
        self::assertArrayNotHasKey('_security_main', $this->client->getRequest()->getSession()->all());
        self::assertSame($account->getId(), $this->service(PendingMfaSession::class)->accountId(
            $this->client->getRequest()->getSession(),
        ));
        self::assertSame($successfulAuditsBefore, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]));

        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->resetLimiter('limiter.identity_mfa', 'webauthn:signin:'.$accountId);
        $crawler = $this->client->request('GET', '/signin/mfa');
        $csrfToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request(
            'POST',
            '/signin/mfa/webauthn/verify',
            server: ['CONTENT_TYPE' => 'application/json', 'HTTP_X_CSRF_TOKEN' => $csrfToken],
            content: '{"id":"verified-passkey-assertion"}',
        );

        self::assertResponseRedirects();
        self::assertSame($successfulAuditsBefore + 1, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
            'eventType' => 'account.social_authentication_succeeded',
        ]));
    }

    private function configureProvider(
        SocialProvider $provider,
        ResourceOwnerInterface $owner,
        ?string $failureMessage = null,
    ): void {
        static::getContainer()->set(
            SocialProviderConfiguration::class,
            $this->configuration($provider, enabled: true),
        );

        $client = new OAuth2Client(
            new FakeOAuth2Provider(
                $owner,
                'https://identity.example.test/login/social/'.$provider->value.'/callback',
                $failureMessage,
            ),
            $this->service(RequestStack::class),
        );
        $registry = $this->createStub(ClientRegistry::class);
        $registry->method('getClient')->willReturnMap([[$provider->value, $client]]);
        static::getContainer()->set(ClientRegistry::class, $registry);
    }

    private function setWebAuthnAuthentication(bool $hasCredentials, bool $assertionValid): void
    {
        $webAuthn = $this->createStub(WebAuthnAuthentication::class);
        $webAuthn->method('isConfigured')->willReturn(true);
        $webAuthn->method('hasCredentials')->willReturn($hasCredentials);
        $webAuthn->method('authenticationOptions')->willReturn(['challenge' => 'test-challenge']);
        $webAuthn->method('verifyAssertion')->willReturn($assertionValid);
        static::getContainer()->set(WebAuthnAuthentication::class, $webAuthn);
    }

    private function configuration(
        SocialProvider $provider,
        bool $enabled,
        bool $incomplete = false,
    ): SocialProviderConfiguration {
        $settings = [
            'enabled' => $enabled,
            'client_id' => 'test-client-id',
            'client_secret' => 'test-client-secret',
        ];

        if ($provider === SocialProvider::Facebook) {
            $settings['graph_api_version'] = 'v23.0';
        }

        if ($provider === SocialProvider::Microsoft) {
            $settings['tenant'] = 'common';
        }

        if ($incomplete) {
            match ($provider) {
                SocialProvider::Google => $settings['client_id'] = '',
                SocialProvider::Facebook => $settings['graph_api_version'] = '',
                SocialProvider::Github => $settings['client_secret'] = '',
                SocialProvider::Microsoft => $settings['tenant'] = '',
            };
        }

        /** @var array<string, array{enabled: bool, client_id: string, client_secret: string, graph_api_version?: string, tenant?: string}> $providers */
        $providers = [$provider->value => $settings];

        return new SocialProviderConfiguration($providers);
    }

    private function owner(
        SocialProvider $provider,
        string $subject,
        ?string $email,
        bool $emailVerified = true,
    ): ResourceOwnerInterface {
        return match ($provider) {
            SocialProvider::Google => new GoogleUser([
                'sub' => $subject,
                'email' => $email,
                'email_verified' => $emailVerified,
                'given_name' => 'Ada',
                'family_name' => 'Lovelace',
            ]),
            SocialProvider::Facebook => new FacebookUser([
                'id' => $subject,
                'email' => $email,
                'first_name' => 'Ada',
                'last_name' => 'Lovelace',
            ]),
            SocialProvider::Github => new GithubResourceOwner([
                'id' => (int) $subject,
                'email' => $email,
            ]),
            SocialProvider::Microsoft => $this->microsoftOwner($subject, $email),
        };
    }

    private function microsoftOwner(string $subject, ?string $email): AzureResourceOwner
    {
        $owner = $this->createStub(AzureResourceOwner::class);
        $owner->method('getId')->willReturn($subject);
        $owner->method('getTenantId')->willReturn('tenant-id');
        $owner->method('getEmail')->willReturn($email);
        $owner->method('getFirstName')->willReturn('Grace');
        $owner->method('getLastName')->willReturn('Hopper');

        return $owner;
    }

    private function startLogin(SocialProvider $provider): string
    {
        $crawler = $this->client->request('GET', '/signin');
        $form = $crawler->filter(sprintf('form[action="/login/social/%s"]', $provider->value))->form();
        $this->client->submit($form);

        return $this->stateFromResponse();
    }

    private function startLink(SocialProvider $provider): string
    {
        $crawler = $this->client->request('GET', '/account/profile/edit');
        $form = $crawler->filter(sprintf('form[action="/account/social/%s"]', $provider->value))->form();
        $this->client->submit($form);

        return $this->stateFromResponse();
    }

    private function completeExplicitPasswordStepUp(): void
    {
        $this->client->request('GET', '/account/security');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $crawler = $this->client->followRedirect();
        $csrfToken = $crawler->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/account/reauthenticate', [
            'password' => self::PASSWORD,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/account/security', Response::HTTP_SEE_OTHER);
    }

    private function stateFromResponse(): string
    {
        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        self::assertIsString($query['state'] ?? null);

        return $query['state'];
    }

    /** @param array<string, string> $parameters */
    private function completeCallback(SocialProvider $provider, string $state, array $parameters = []): void
    {
        $query = $parameters + ['code' => 'authorization-code', 'state' => $state];
        $this->client->request(
            'GET',
            '/login/social/'.$provider->value.'/callback?'.http_build_query($query),
        );
    }

    private function createActiveAccount(string $email): LocalAccount
    {
        $account = new LocalAccount($email);
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword(
            $account,
            self::PASSWORD,
        ));
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    /** @return array<string, mixed> */
    private function identityEmailPayload(): array
    {
        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);

        foreach ($transport->getSent() as $envelope) {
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

    private function emailPath(string $body): string
    {
        self::assertSame(1, preg_match('~https?://\S+~', $body, $matches));
        self::assertIsString($matches[0] ?? null);
        $path = parse_url($matches[0], PHP_URL_PATH);
        self::assertIsString($path);

        return $path;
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

    private function legalConsentAcknowledgement(): LegalConsentAcknowledgement
    {
        $policies = $this->service(LegalPolicyConfiguration::class);
        $terms = $policies->terms();
        $privacy = $policies->privacy();
        self::assertInstanceOf(LegalPolicy::class, $terms);
        self::assertInstanceOf(LegalPolicy::class, $privacy);

        return new LegalConsentAcknowledgement(true, $terms->url, true, $privacy->url);
    }

    private function submitSocialCompletion(): void
    {
        $crawler = $this->client->followRedirect();
        $form = $crawler->selectButton('Complete registration')->form([
            'form[given_name]' => 'Social',
            'form[family_name]' => 'Account',
        ] + $this->legalConsentFields());
        $this->client->submit($form);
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
