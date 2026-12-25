<?php

declare(strict_types=1);

namespace App\Tests\Integration\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\IdentityAuditEvent;
use App\Entity\IdentityToken;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountRecoveryService;
use App\Identity\AccountSettingsService;
use App\Identity\AccountState;
use App\Identity\IdentityAuditLogger;
use App\Identity\IdentityMailer;
use App\Identity\IdentityTokenManager;
use App\Identity\LegalConsentAcknowledgement;
use App\Identity\LegalConsentRetentionPolicy;
use App\Identity\LegalPolicy;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\LocalCredentialAuthenticator;
use App\Identity\OrganizationAuthorizationService;
use App\Identity\OrganizationMembershipService;
use App\Identity\PasswordPolicy;
use App\Identity\ProfilePhotoStorage;
use App\Identity\SecretCipher;
use App\Identity\SocialProvider;
use App\Identity\TokenPurpose;
use App\Identity\TotpMfaService;
use App\Message\RequestPasswordRecovery;
use App\MessageHandler\RequestPasswordRecoveryHandler;
use App\Repository\AccountLegalConsentRepository;
use App\Repository\IdentityAuditEventRepository;
use App\Repository\IdentityTokenRepository;
use App\Repository\LocalAccountRepository;
use App\Repository\SocialIdentityRepository;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Driver\AbstractException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ManagerRegistry;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Workflow\Exception\LogicException as WorkflowLogicException;
use Symfony\Component\Workflow\Registry;

final class IdentityLifecycleTest extends KernelTestCase
{
    private EntityManagerInterface $entityManager;
    private LocalAccountRepository $accounts;

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = $this->service(LocalAccountRepository::class);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testWorkflowAllowsOnlyDeclaredAccountTransitions(): void
    {
        $account = new LocalAccount('workflow@example.test');
        $workflow = $this->service(Registry::class)->get($account, 'identity_account');

        self::assertTrue($workflow->can($account, 'self_signup'));
        self::assertFalse($workflow->can($account, 'verify_email'));
        $workflow->apply($account, 'self_signup');
        self::assertSame(AccountState::PendingVerification, $account->getState());

        $workflow->apply($account, 'verify_email');
        self::assertSame(AccountState::Active, $account->getState());
        self::assertTrue($workflow->can($account, 'disable'));
        $workflow->apply($account, 'disable');
        self::assertSame(AccountState::Disabled, $account->getState());

        $this->expectException(WorkflowLogicException::class);
        $workflow->apply($account, 'verify_email');
    }

    public function testLocalAndSocialSignupFailClosedWhenLegalPoliciesAreUnavailable(): void
    {
        static::getContainer()->set(
            LegalPolicyConfiguration::class,
            new LegalPolicyConfiguration('', ''),
        );
        $lifecycle = $this->service(AccountLifecycleService::class);
        $acknowledgement = new LegalConsentAcknowledgement(false, '', false, '');
        $localEmail = sprintf('signup-no-policy-%s@example.test', bin2hex(random_bytes(6)));

        self::assertFalse($lifecycle->register(
            $localEmail,
            'a sufficiently long password',
            'Policy',
            'Unavailable',
            $acknowledgement,
        ));
        self::assertNull($this->accounts->findByEmail($localEmail));

        $subject = 'no-policy-'.bin2hex(random_bytes(6));
        $socialEmail = sprintf('social-no-policy-%s@example.test', bin2hex(random_bytes(6)));
        self::assertNull($lifecycle->registerFromSocial(
            SocialProvider::Google,
            $subject,
            $socialEmail,
            'Policy',
            'Unavailable',
            $acknowledgement,
        ));
        self::assertNull($this->accounts->findByEmail($socialEmail));
        self::assertNull($this->service(SocialIdentityRepository::class)
            ->findByProviderAndSubject(SocialProvider::Google, $subject));
        self::assertSame(0, $this->entityManager->getRepository(AccountLegalConsent::class)->count([]));
    }

    public function testSignupVerificationExpiryAndTokenReuseAreHandled(): void
    {
        $lifecycle = $this->service(AccountLifecycleService::class);
        $tokens = $this->service(IdentityTokenManager::class);
        $tokenRepository = $this->service(IdentityTokenRepository::class);
        $auditEvents = $this->service(IdentityAuditEventRepository::class);
        $clock = $this->service(ClockInterface::class);

        $lifecycle->register('Alice@Example.test', 'a sufficiently long password', 'Alice', 'Example', $this->legalConsentAcknowledgement());
        $account = $this->accounts->findByEmail('alice@example.test');
        self::assertNotNull($account);
        self::assertSame(AccountState::PendingVerification, $account->getState());
        self::assertSame('Alice', $account->getGivenName());
        self::assertSame('Example', $account->getFamilyName());
        self::assertSame('Alice Example', $account->getDisplayName());
        self::assertNull($account->getOrganizationOrNull());
        $signupEvent = $this->entityManager->getRepository(IdentityAuditEvent::class)->findOneBy([
            'account' => $account,
            'eventType' => 'account.self_signup',
        ]);
        self::assertInstanceOf(IdentityAuditEvent::class, $signupEvent);
        self::assertNull($signupEvent->getOrganization());
        $consent = $this->entityManager->getRepository(AccountLegalConsent::class)->findOneBy(['account' => $account]);
        self::assertInstanceOf(AccountLegalConsent::class, $consent);
        self::assertNull($consent->getOrganization());
        self::assertSame(hash('sha256', 'https://terms.example.test/policy'), $consent->getTermsPolicyIdentifier());
        self::assertSame('url-derived', $consent->getTermsPolicyVersion());
        self::assertSame(hash('sha256', 'https://privacy.example.test/policy'), $consent->getPrivacyPolicyIdentifier());
        self::assertSame('url-derived', $consent->getPrivacyPolicyVersion());
        self::assertNotSame('a sufficiently long password', $account->getPassword());

        $verificationToken = $tokens->issue(
            $account,
            TokenPurpose::EmailVerification,
            $clock->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();
        $storedToken = $tokenRepository->findByHashAndPurpose(hash('sha256', $verificationToken), TokenPurpose::EmailVerification);
        self::assertNotNull($storedToken);
        self::assertNotSame($verificationToken, $storedToken->getTokenHash());

        self::assertTrue($lifecycle->verifyEmail($verificationToken));
        $this->entityManager->clear();
        $verifiedAccount = $this->accounts->findByEmail('alice@example.test');
        self::assertNotNull($verifiedAccount);
        self::assertSame(AccountState::Active, $verifiedAccount->getState());
        $verifiedOrganization = $verifiedAccount->getOrganization();
        self::assertSame('Example', $verifiedOrganization->getName());
        $verifiedSignupEvent = $this->entityManager->getRepository(IdentityAuditEvent::class)->findOneBy([
            'account' => $verifiedAccount,
            'eventType' => 'account.self_signup',
        ]);
        self::assertInstanceOf(IdentityAuditEvent::class, $verifiedSignupEvent);
        self::assertSame($verifiedOrganization->getId(), $verifiedSignupEvent->getOrganization()?->getId());
        $verifiedSignupEventId = $verifiedSignupEvent->getId();
        self::assertNotNull($verifiedSignupEventId);
        $retentionCutoff = $clock->now()->modify('+1 day');
        self::assertGreaterThan(0, $auditEvents->countExpiredForOrganization($verifiedOrganization, $retentionCutoff));
        self::assertGreaterThan(0, $auditEvents->deleteExpiredForOrganization($verifiedOrganization, $retentionCutoff));
        $remainingSignupEvents = filter_var($this->entityManager->getConnection()->fetchOne(
            'SELECT COUNT(*) FROM identity_audit_events WHERE id = :id',
            ['id' => $verifiedSignupEventId],
        ), FILTER_VALIDATE_INT);
        self::assertSame(0, $remainingSignupEvents);
        $verifiedConsent = $this->service(AccountLegalConsentRepository::class)->findForAccount($verifiedAccount);
        self::assertNotNull($verifiedConsent);
        self::assertSame($verifiedOrganization->getId(), $verifiedConsent->getOrganization()?->getId());
        self::assertFalse($lifecycle->verifyEmail($verificationToken));

        $lifecycle->register(
            'expired@example.test',
            'another sufficiently long password',
            'Expired',
            'Account',
            $this->legalConsentAcknowledgement(),
        );
        $expiredAccount = $this->accounts->findByEmail('expired@example.test');
        self::assertNotNull($expiredAccount);
        $expiredToken = $tokens->issue(
            $expiredAccount,
            TokenPurpose::EmailVerification,
            $clock->now()->modify('-1 second'),
        );
        $this->entityManager->flush();

        self::assertFalse($lifecycle->verifyEmail($expiredToken));
        self::assertSame(AccountState::Expired, $expiredAccount->getState());
        self::assertFalse($lifecycle->verifyEmail($expiredToken));
    }

    public function testFullyMigratedSchemaAllowsOrganizationlessSignupConsentUntilVerification(): void
    {
        $email = sprintf('migrated-signup-%s@example.test', bin2hex(random_bytes(6)));
        $lifecycle = $this->service(AccountLifecycleService::class);
        self::assertTrue($lifecycle->register(
            $email,
            'a sufficiently long password',
            'Migrated',
            'Signup',
            $this->legalConsentAcknowledgement(),
        ));

        $account = $this->accounts->findByEmail($email);
        self::assertNotNull($account);
        self::assertNull($account->getOrganizationOrNull());
        $consent = $this->service(AccountLegalConsentRepository::class)->findForAccount($account);
        self::assertInstanceOf(AccountLegalConsent::class, $consent);
        self::assertNull($consent->getOrganization());

        $clock = $this->service(ClockInterface::class);
        $token = $this->service(IdentityTokenManager::class)->issue(
            $account,
            TokenPurpose::EmailVerification,
            $clock->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();
        self::assertTrue($lifecycle->verifyEmail($token));
        self::assertTrue($account->hasVerifiedPrimaryEmail());
        $accountOrganization = $account->getOrganizationOrNull();
        self::assertInstanceOf(Organization::class, $accountOrganization);
        $consentOrganization = $consent->getOrganization();
        self::assertInstanceOf(Organization::class, $consentOrganization);
        self::assertSame($accountOrganization->getId(), $consentOrganization->getId());
    }

    public function testLocalAndSocialSignupWorkWithoutADefaultOrganization(): void
    {
        $this->entityManager->getConnection()->executeStatement('TRUNCATE TABLE organizations CASCADE');
        $this->entityManager->clear();

        $lifecycle = $this->service(AccountLifecycleService::class);
        $tokens = $this->service(IdentityTokenManager::class);
        $clock = $this->service(ClockInterface::class);

        self::assertTrue($lifecycle->register(
            'no-default-local@example.test',
            'a sufficiently long password',
            'Local',
            'Signup',
            $this->legalConsentAcknowledgement(),
        ));
        $localAccount = $this->accounts->findByEmail('no-default-local@example.test');
        self::assertNotNull($localAccount);
        self::assertNull($localAccount->getOrganizationOrNull());
        $localToken = $tokens->issue(
            $localAccount,
            TokenPurpose::EmailVerification,
            $clock->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();
        self::assertTrue($lifecycle->verifyEmail($localToken));
        $this->entityManager->clear();
        $localAccount = $this->accounts->findByEmail('no-default-local@example.test');
        self::assertNotNull($localAccount);
        self::assertSame('Signup', $localAccount->getOrganization()->getName());
        $localSignupEvent = $this->entityManager->getRepository(IdentityAuditEvent::class)->findOneBy([
            'account' => $localAccount,
            'eventType' => 'account.self_signup',
        ]);
        self::assertInstanceOf(IdentityAuditEvent::class, $localSignupEvent);
        self::assertSame($localAccount->getOrganization()->getId(), $localSignupEvent->getOrganization()?->getId());

        $socialAccount = $lifecycle->registerFromSocial(
            SocialProvider::Google,
            'no-default-social-subject',
            'no-default-social@example.test',
            'Social',
            'Signup',
            $this->legalConsentAcknowledgement(),
        );
        self::assertInstanceOf(LocalAccount::class, $socialAccount);
        self::assertNull($socialAccount->getOrganizationOrNull());
        $socialToken = $tokens->issue(
            $socialAccount,
            TokenPurpose::EmailVerification,
            $clock->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();
        self::assertTrue($lifecycle->verifyEmail($socialToken));
        $this->entityManager->clear();
        $socialAccount = $this->accounts->findByEmail('no-default-social@example.test');
        self::assertNotNull($socialAccount);
        self::assertSame('Signup', $socialAccount->getOrganization()->getName());
        $socialSignupEvent = $this->entityManager->getRepository(IdentityAuditEvent::class)->findOneBy([
            'account' => $socialAccount,
            'eventType' => 'account.social_signup',
        ]);
        self::assertInstanceOf(IdentityAuditEvent::class, $socialSignupEvent);
        self::assertSame($socialAccount->getOrganization()->getId(), $socialSignupEvent->getOrganization()?->getId());
    }

    public function testInvitationExpiryAcceptanceAndAuthenticationEnforcement(): void
    {
        $workflowRegistry = $this->service(Registry::class);
        $tokens = $this->service(IdentityTokenManager::class);
        $lifecycle = $this->service(AccountLifecycleService::class);
        $clock = $this->service(ClockInterface::class);

        $expiredInvitation = new LocalAccount('expired-invitation@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $expiredInvitation);
        $workflowRegistry->get($expiredInvitation, 'identity_account')->apply($expiredInvitation, 'admin_invite');
        $this->entityManager->persist($expiredInvitation);
        $expiredToken = $tokens->issue($expiredInvitation, TokenPurpose::Invitation, $clock->now()->modify('-1 second'));
        $this->entityManager->flush();

        self::assertFalse($lifecycle->acceptInvitation(
            $expiredToken,
            'invited account password',
            'Expired',
            'Person',
            $this->legalConsentAcknowledgement(),
        ));
        self::assertSame(AccountState::Expired, $expiredInvitation->getState());
        self::assertFalse($lifecycle->acceptInvitation(
            $expiredToken,
            'invited account password',
            'Expired',
            'Person',
            $this->legalConsentAcknowledgement(),
        ));

        $invited = new LocalAccount('invited@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $invited);
        $workflowRegistry->get($invited, 'identity_account')->apply($invited, 'admin_invite');
        $this->entityManager->persist($invited);
        $validToken = $tokens->issue($invited, TokenPurpose::Invitation, $clock->now()->modify('+1 day'));
        $this->entityManager->flush();

        self::assertTrue($lifecycle->acceptInvitation(
            $validToken,
            'invited account password',
            'Invited',
            'Person',
            $this->legalConsentAcknowledgement(),
        ));
        self::assertSame(AccountState::Active, $invited->getState());
        self::assertSame('Invited', $invited->getGivenName());
        self::assertSame('Person', $invited->getFamilyName());
        self::assertFalse($lifecycle->acceptInvitation(
            $validToken,
            'invited account password',
            'Invited',
            'Person',
            $this->legalConsentAcknowledgement(),
        ));

        $authenticator = $this->service(LocalCredentialAuthenticator::class);
        self::assertNull($authenticator->authenticate('invited@example.test', 'wrong password'));
        self::assertNotNull($authenticator->authenticate('invited@example.test', 'invited account password'));

        $workflowRegistry->get($invited, 'identity_account')->apply($invited, 'disable');
        $this->entityManager->flush();
        self::assertNull($authenticator->authenticate('invited@example.test', 'invited account password'));
        self::assertNull($authenticator->authenticate('missing@example.test', 'wrong password'));
    }

    public function testPasswordRecoveryExpiryReuseAndPasswordReplacement(): void
    {
        $account = $this->activeAccount('recovery@example.test');
        $tokens = $this->service(IdentityTokenManager::class);
        $recovery = $this->service(AccountRecoveryService::class);
        $clock = $this->service(ClockInterface::class);

        $expiredToken = $tokens->issue($account, TokenPurpose::PasswordRecovery, $clock->now()->modify('-1 second'));
        $this->entityManager->flush();
        self::assertFalse($recovery->reset($expiredToken, 'replacement password'));
        self::assertFalse($recovery->reset($expiredToken, 'replacement password'));

        $olderToken = $tokens->issue($account, TokenPurpose::PasswordRecovery, $clock->now()->modify('+30 minutes'));
        $validToken = $tokens->issue($account, TokenPurpose::PasswordRecovery, $clock->now()->modify('+30 minutes'));
        $this->entityManager->flush();
        self::assertTrue($recovery->reset($validToken, 'replacement password'));
        self::assertFalse($recovery->reset($validToken, 'replacement password'));
        self::assertFalse($recovery->reset($olderToken, 'another replacement password'));

        $authenticator = $this->service(LocalCredentialAuthenticator::class);
        self::assertNull($authenticator->authenticate('recovery@example.test', 'old account password'));
        self::assertNotNull($authenticator->authenticate('recovery@example.test', 'replacement password'));
    }

    public function testRecoveryCannotProceedWhenManagedAccountWasDisabledInDatabase(): void
    {
        $requestAccount = $this->activeAccount('stale-request@example.test');
        $resetAccount = $this->activeAccount('stale-reset@example.test');
        $tokens = $this->service(IdentityTokenManager::class);
        $clock = $this->service(ClockInterface::class);
        $recoveryToken = $tokens->issue(
            $resetAccount,
            TokenPurpose::PasswordRecovery,
            $clock->now()->modify('+30 minutes'),
        );
        $originalPasswordHash = $resetAccount->getPassword();
        self::assertNotNull($originalPasswordHash);
        $this->entityManager->flush();

        $requestAccountId = $requestAccount->getId();
        $resetAccountId = $resetAccount->getId();
        self::assertNotNull($requestAccountId);
        self::assertNotNull($resetAccountId);
        $this->entityManager->getConnection()->executeStatement(
            'UPDATE local_accounts SET workflow_state = ? WHERE id = ?',
            [AccountState::Disabled->value, $requestAccountId],
        );
        $this->entityManager->getConnection()->executeStatement(
            'UPDATE local_accounts SET workflow_state = ? WHERE id = ?',
            [AccountState::Disabled->value, $resetAccountId],
        );

        self::assertTrue($requestAccount->isActive());
        self::assertTrue($resetAccount->isActive());

        $recovery = $this->service(AccountRecoveryService::class);
        $recovery->request($requestAccount->getEmail(), $clock->now());

        self::assertCount(0, $this->entityManager->getRepository(IdentityToken::class)->findBy([
            'account' => $requestAccount,
            'purpose' => TokenPurpose::PasswordRecovery,
        ]));
        self::assertFalse($recovery->reset($recoveryToken, 'replacement password'));
        self::assertSame(AccountState::Disabled, $resetAccount->getState());
        self::assertSame($originalPasswordHash, $resetAccount->getPassword());
        $storedToken = $this->service(IdentityTokenRepository::class)->findByHashAndPurpose(
            hash('sha256', $recoveryToken),
            TokenPurpose::PasswordRecovery,
        );
        self::assertNotNull($storedToken);
        self::assertNull($storedToken->getConsumedAt());
    }

    public function testDisablingAnAccountRevokesOutstandingRecoveryTokens(): void
    {
        $account = $this->activeAccount('disabled-recovery@example.test');
        self::assertSame(0, $account->getSecurityVersion());
        $tokens = $this->service(IdentityTokenManager::class);
        $clock = $this->service(ClockInterface::class);
        $token = $tokens->issue($account, TokenPurpose::PasswordRecovery, $clock->now()->modify('+30 minutes'));
        $this->entityManager->flush();

        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);
        $lifecycle = $this->service(AccountLifecycleService::class);
        $lifecycle->disable($owner, $account, $session);
        $lifecycle->activate($owner, $account, $session);

        self::assertSame(AccountState::Active, $account->getState());
        self::assertSame(1, $account->getSecurityVersion());
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->accounts->find($accountId);
        self::assertNotNull($account);
        self::assertSame(1, $account->getSecurityVersion());
        self::assertFalse($this->service(AccountRecoveryService::class)->reset($token, 'replacement password'));
    }

    public function testQueuedRecoveryRequestsIgnoreDuplicatesAndStaleMessages(): void
    {
        $account = $this->activeAccount('queued-recovery@example.test');
        $tokens = $this->service(IdentityTokenManager::class);
        $recovery = $this->service(AccountRecoveryService::class);
        $handler = $this->service(RequestPasswordRecoveryHandler::class);
        $clock = $this->service(ClockInterface::class);

        $olderToken = $tokens->issue(
            $account,
            TokenPurpose::PasswordRecovery,
            $clock->now()->modify('+30 minutes'),
            $clock->now()->modify('-1 second'),
        );
        $this->entityManager->flush();
        $firstRequestAt = $clock->now();
        $cipher = $this->service(SecretCipher::class);
        $handler(new RequestPasswordRecovery($cipher->encrypt($account->getEmail()), $firstRequestAt));

        self::assertFalse($recovery->reset($olderToken, 'replacement password'));

        $newerRequestAt = $firstRequestAt->modify('+1 microsecond');
        $handler(new RequestPasswordRecovery($cipher->encrypt($account->getEmail()), $newerRequestAt));
        $handler(new RequestPasswordRecovery($cipher->encrypt($account->getEmail()), $newerRequestAt));
        $handler(new RequestPasswordRecovery($cipher->encrypt($account->getEmail()), $firstRequestAt));

        $outstanding = $this->entityManager->getRepository(IdentityToken::class)->findBy([
            'account' => $account,
            'purpose' => TokenPurpose::PasswordRecovery,
            'consumedAt' => null,
        ]);
        self::assertCount(1, $outstanding);
    }

    public function testRecoveryRequestCanBeRetriedAfterMailDispatchFailure(): void
    {
        $account = $this->activeAccount('dispatch-retry@example.test');
        $clock = $this->service(ClockInterface::class);
        $cipher = $this->service(SecretCipher::class);
        $message = new RequestPasswordRecovery($cipher->encrypt($account->getEmail()), $clock->now());
        $attempts = 0;
        $messageBus = $this->createMock(MessageBusInterface::class);
        $messageBus->expects(self::exactly(2))
            ->method('dispatch')
            ->willReturnCallback(static function (object $message, array $stamps = []) use (&$attempts): Envelope {
                ++$attempts;

                if ($attempts === 1) {
                    throw new \RuntimeException('temporary dispatch failure');
                }

                return new Envelope($message, $stamps);
            });
        static::getContainer()->set(MessageBusInterface::class, $messageBus);
        $mailer = $this->service(IdentityMailer::class);

        try {
            $this->service(RequestPasswordRecoveryHandler::class)($message);
            self::fail('The first dispatch should fail.');
        } catch (\RuntimeException $exception) {
            self::assertSame('temporary dispatch failure', $exception->getMessage());
        }

        $registry = $this->service(ManagerRegistry::class);
        $registry->resetManager();
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = new LocalAccountRepository($registry);
        $tokens = new IdentityTokenManager(
            $this->entityManager,
            new IdentityTokenRepository($registry),
            $clock,
        );
        $recovery = new AccountRecoveryService(
            $this->entityManager,
            $this->accounts,
            $tokens,
            $this->service(UserPasswordHasherInterface::class),
            $this->service(PasswordPolicy::class),
            $mailer,
            $this->service(IdentityAuditLogger::class),
            $clock,
        );

        (new RequestPasswordRecoveryHandler($recovery, $cipher))($message);

        $retriedAccount = $this->accounts->findByEmail($account->getEmail());
        self::assertNotNull($retriedAccount);
        self::assertCount(1, $this->entityManager->getRepository(IdentityToken::class)->findBy([
            'account' => $retriedAccount,
            'purpose' => TokenPurpose::PasswordRecovery,
            'consumedAt' => null,
        ]));
        self::assertSame(2, $attempts);
    }

    public function testSignupRollsBackWhenVerificationEmailDispatchFails(): void
    {
        $email = sprintf('signup-dispatch-failure-%s@example.test', bin2hex(random_bytes(6)));
        $messageBus = $this->createMock(MessageBusInterface::class);
        $messageBus->expects(self::once())
            ->method('dispatch')
            ->willThrowException(new \RuntimeException('temporary dispatch failure'));
        static::getContainer()->set(MessageBusInterface::class, $messageBus);

        try {
            $this->service(AccountLifecycleService::class)->register(
                $email,
                'a sufficiently long signup password',
                'Signup',
                'Failure',
                $this->legalConsentAcknowledgement(),
            );
            self::fail('Signup should fail when email dispatch fails.');
        } catch (\RuntimeException $exception) {
            self::assertSame('temporary dispatch failure', $exception->getMessage());
        }

        $registry = $this->service(ManagerRegistry::class);
        $registry->resetManager();
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = new LocalAccountRepository($registry);

        $this->assertAccountCreationWasRolledBack($email, 'account.self_signup');
    }

    public function testInvitationRollsBackWhenInvitationEmailDispatchFails(): void
    {
        $email = sprintf('invite-dispatch-failure-%s@example.test', bin2hex(random_bytes(6)));
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);

        $messageBus = $this->createMock(MessageBusInterface::class);
        $messageBus->expects(self::once())
            ->method('dispatch')
            ->willThrowException(new \RuntimeException('temporary dispatch failure'));
        static::getContainer()->set(MessageBusInterface::class, $messageBus);

        try {
            $this->service(AccountLifecycleService::class)->invite($owner, $email, $session);
            self::fail('Invitation should fail when email dispatch fails.');
        } catch (\RuntimeException $exception) {
            self::assertSame('temporary dispatch failure', $exception->getMessage());
        }

        $registry = $this->service(ManagerRegistry::class);
        $registry->resetManager();
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = new LocalAccountRepository($registry);

        $this->assertAccountCreationWasRolledBack($email, 'organization.member_invited');
    }

    public function testSelfSignupHashesPasswordBeforeCheckingForDuplicateAccount(): void
    {
        $account = new LocalAccount('duplicate-signup@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setPasswordHash('existing password hash');
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        $hasher = $this->createMock(UserPasswordHasherInterface::class);
        $hasher->expects(self::once())
            ->method('hashPassword')
            ->with(self::isInstanceOf(LocalAccount::class), 'duplicate signup password')
            ->willReturn('hashed duplicate signup password');
        static::getContainer()->set(UserPasswordHasherInterface::class, $hasher);

        $this->service(AccountLifecycleService::class)->register(
            'duplicate-signup@example.test',
            'duplicate signup password',
            'Duplicate',
            'Signup',
            $this->legalConsentAcknowledgement(),
        );

        self::assertSame(AccountState::Active, $account->getState());
        self::assertNotSame('hashed duplicate signup password', $account->getPassword());
    }

    public function testTotpEncryptionRecoveryCodeReuseAndInvalidCodes(): void
    {
        $account = $this->activeAccount('mfa@example.test');
        $mfa = $this->service(TotpMfaService::class);
        $clock = $this->service(ClockInterface::class);
        $enrollment = $mfa->beginEnrollment($account);
        self::assertNotSame($enrollment->secret, $account->getTotpSecret());
        self::assertStringContainsString('otpauth://totp/', $enrollment->provisioningUri);

        $totp = TOTP::createFromSecret($enrollment->secret, $clock);
        $timestamp = max(0, $clock->now()->getTimestamp());
        $currentCode = $totp->at($timestamp);
        $recoveryCodes = $mfa->confirmEnrollment($account, $currentCode);
        self::assertNotNull($recoveryCodes);
        self::assertCount(10, $recoveryCodes);
        self::assertTrue($account->isTotpEnabled());

        $badCode = $currentCode === '000000' ? '000001' : '000000';
        self::assertFalse($mfa->verifyChallenge($account, $badCode));
        self::assertTrue($mfa->verifyChallenge(
            $account,
            $totp->at(max(0, $clock->now()->getTimestamp() + $totp->getPeriod())),
        ));
        self::assertTrue($mfa->verifyChallenge($account, $recoveryCodes[0]));
        self::assertFalse($mfa->verifyChallenge($account, $recoveryCodes[0]));
    }

    public function testTotpTimeStepsCannotBeReused(): void
    {
        $account = $this->activeAccount('totp-replay@example.test');
        $mfa = $this->service(TotpMfaService::class);
        $clock = $this->service(ClockInterface::class);
        $enrollment = $mfa->beginEnrollment($account);
        $totp = TOTP::createFromSecret($enrollment->secret, $clock);
        $timestamp = max(0, $clock->now()->getTimestamp());
        $currentCode = $totp->at($timestamp);

        self::assertNotNull($mfa->confirmEnrollment($account, $currentCode));
        self::assertFalse($mfa->verifyChallenge($account, $currentCode));

        $nextCode = $totp->at(max(0, $timestamp + $totp->getPeriod()));
        self::assertTrue($mfa->verifyChallenge($account, $nextCode));
        self::assertFalse($mfa->verifyChallenge($account, $nextCode));
    }

    public function testProvisioningRequiresAnOrganizationOwner(): void
    {
        $member = $this->activeAccount('non-owner-provisioner@example.test');
        $member->setRoles(['ROLE_SUPER_ADMIN']);
        $this->entityManager->flush();
        $session = $this->sessionWithFreshStepUp($member);
        $this->service(TokenStorageInterface::class)->setToken(
            new UsernamePasswordToken($member, 'main', $member->getRoles()),
        );
        self::assertNotSame($member->getId(), $member->getOrganization()->getOwnerAccount()->getId());

        $this->expectException(AccessDeniedException::class);

        $this->service(AccountLifecycleService::class)->provision(
            owner: $member,
            email: 'provisioned@example.test',
            givenName: 'Unauthorized',
            familyName: 'Account',
            password: 'provisioned account password',
            session: $session,
        );
    }

    public function testProvisionedActiveAccountRemainsUnverifiedAndCannotReceiveOwnership(): void
    {
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);
        $provisioned = $this->service(AccountLifecycleService::class)->provision(
            owner: $owner,
            email: 'unverified-provision@example.test',
            givenName: 'Unverified',
            familyName: 'Provision',
            password: 'a sufficiently long provision password',
            session: $session,
        );

        self::assertTrue($provisioned->isActive());
        self::assertFalse($provisioned->hasVerifiedPrimaryEmail());
        $organization = $provisioned->getOrganization();
        $provisionedId = $provisioned->getId();
        self::assertNotNull($provisionedId);

        try {
            $this->service(\App\Identity\OrganizationOwnershipService::class)->requestTransfer(
                $owner,
                $provisionedId,
                $session,
            );
            self::fail('Ownership transfer requests must reject active accounts with unverified primary email.');
        } catch (AccessDeniedException) {
            self::assertFalse($provisioned->hasVerifiedPrimaryEmail());
        }

        try {
            $organization->transferOwnershipTo($provisioned);
            self::fail('An active but unverified account must not become an organization owner.');
        } catch (\InvalidArgumentException) {
            self::assertSame($owner->getId(), $organization->getOwnerAccount()->getId());
        }

        $provisioned->markPrimaryEmailVerified($this->service(ClockInterface::class)->now());
        $organization->transferOwnershipTo($provisioned);
        self::assertSame($provisioned->getId(), $organization->getOwnerAccount()->getId());
    }

    public function testOwnerInvitationTreatsConcurrentEmailConstraintViolationAsDuplicate(): void
    {
        $exception = $this->uniqueConstraintViolation('UNIQUE constraint failed: local_accounts.email');
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())
            ->method('wrapInTransaction')
            ->willThrowException($exception);
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);

        self::assertFalse($this->lifecycleWithEntityManager($entityManager)->invite(
            $owner,
            'race-invite@example.test',
            $session,
        ));
    }

    public function testOwnerProvisioningConvertsConcurrentEmailConstraintViolationToDomainConflict(): void
    {
        $exception = $this->uniqueConstraintViolation(
            'duplicate key value violates unique constraint "uniq_local_accounts_email"',
        );
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())->method('persist');
        $entityManager->expects(self::once())
            ->method('wrapInTransaction')
            ->willReturnCallback(static fn (callable $transaction): mixed => $transaction());
        $entityManager->expects(self::once())
            ->method('flush')
            ->willThrowException($exception);
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);

        try {
            $this->lifecycleWithEntityManager($entityManager)->provision(
                owner: $owner,
                email: 'race-provision@example.test',
                givenName: 'Race',
                familyName: 'Provision',
                password: 'a sufficiently long provision password',
                session: $session,
            );
            self::fail('A concurrent email conflict must be reported as a domain conflict.');
        } catch (\DomainException $domainException) {
            self::assertSame('The account already exists.', $domainException->getMessage());
            self::assertSame($exception, $domainException->getPrevious());
        }
    }

    public function testOwnerEmailUpdateRejectsAnExistingAddressWithoutChangingMember(): void
    {
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $account = $this->activeAccount('original-email@example.test');
        $existingAccount = $this->activeAccount('existing-email@example.test');
        $session = $this->sessionWithFreshStepUp($owner);

        self::assertFalse($this->service(AccountLifecycleService::class)->updateEmail(
            $owner,
            $account,
            $existingAccount->getEmail(),
            $session,
        ));
        self::assertSame('original-email@example.test', $account->getEmail());
        self::assertNull($account->getPendingEmail());
    }

    public function testOwnerProvisioningRethrowsOtherUniqueConstraintViolations(): void
    {
        $exception = $this->uniqueConstraintViolation(
            'duplicate key value violates unique constraint "uniq_local_accounts_subject_id"',
        );
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())->method('persist');
        $entityManager->expects(self::once())
            ->method('wrapInTransaction')
            ->willReturnCallback(static fn (callable $transaction): mixed => $transaction());
        $entityManager->expects(self::once())
            ->method('flush')
            ->willThrowException($exception);
        $owner = $this->authenticateAsDefaultOrganizationOwner();
        $session = $this->sessionWithFreshStepUp($owner);

        try {
            $this->lifecycleWithEntityManager($entityManager)->provision(
                owner: $owner,
                email: 'unrelated-conflict@example.test',
                givenName: 'Unrelated',
                familyName: 'Conflict',
                password: 'a sufficiently long provision password',
                session: $session,
            );
            self::fail('Non-email constraint violations must propagate unchanged.');
        } catch (UniqueConstraintViolationException $caught) {
            self::assertSame($exception, $caught);
        }
    }

    public function testActiveAccountCanUpdateAndPersistItsDisplayName(): void
    {
        $account = $this->activeAccount('profile-update@example.test');
        $displayName = str_repeat('A', 120);

        $this->service(AccountLifecycleService::class)->updateProfile($account, '  '.$displayName.'  ');
        $this->entityManager->clear();

        $persistedAccount = $this->accounts->findByEmail('profile-update@example.test');
        self::assertNotNull($persistedAccount);
        self::assertSame($displayName, $persistedAccount->getDisplayName());
    }

    public function testInactiveAccountCannotUpdateItsDisplayName(): void
    {
        $account = new LocalAccount('disabled-profile@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Disabled->value);
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        $this->expectException(AccessDeniedException::class);

        $this->service(AccountLifecycleService::class)->updateProfile($account, 'Ada Lovelace');
    }

    public function testInvalidDisplayNameIsRejectedBeforeOpeningATransaction(): void
    {
        $account = $this->activeAccount('invalid-profile@example.test');

        try {
            $this->service(AccountLifecycleService::class)->updateProfile($account, " \t\n ");
            self::fail('A blank display name should be rejected.');
        } catch (\InvalidArgumentException) {
            self::assertTrue($this->entityManager->isOpen());
            self::assertNull($account->getDisplayName());
        }
    }

    public function testStaleConsentDoesNotConsumeInvitationOrActivateAccount(): void
    {
        $account = new LocalAccount('stale-consent-invitation@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $this->service(Registry::class)->get($account, 'identity_account')->apply($account, 'admin_invite');
        $this->entityManager->persist($account);
        $token = $this->service(IdentityTokenManager::class)->issue(
            $account,
            TokenPurpose::Invitation,
            $this->service(ClockInterface::class)->now()->modify('+1 hour'),
        );
        $this->entityManager->flush();
        $current = $this->legalConsentAcknowledgement();
        $stale = new LegalConsentAcknowledgement(
            $current->termsAccepted,
            'https://terms.example.test/old-policy',
            $current->privacyAccepted,
            $current->privacyUrl,
        );

        self::assertFalse($this->service(AccountLifecycleService::class)->acceptInvitation(
            $token,
            'a sufficiently long invitation password',
            'Stale',
            'Consent',
            $stale,
        ));
        self::assertFalse($account->isActive());
        self::assertCount(1, $this->entityManager->getRepository(IdentityToken::class)->findBy([
            'account' => $account,
            'consumedAt' => null,
        ]));
        self::assertTrue($this->service(AccountLifecycleService::class)->acceptInvitation(
            $token,
            'a sufficiently long invitation password',
            'Current',
            'Consent',
            $current,
        ));
        self::assertSame('Current', $account->getGivenName());
        self::assertInstanceOf(AccountLegalConsent::class, $this->entityManager
            ->getRepository(AccountLegalConsent::class)
            ->findOneBy(['account' => $account]));
    }

    public function testStructuredNamesAndDisplayNameRemainIndependent(): void
    {
        $account = new LocalAccount('independent-names@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setRegistrationNames('  Ada  ', 'Lovelace');
        $account->setWorkflowState(AccountState::Active->value);
        $account->setDisplayName('Ada Byron');
        $this->entityManager->persist($account);
        $this->entityManager->flush();
        $this->entityManager->clear();

        $persisted = $this->accounts->findByEmail('independent-names@example.test');
        self::assertNotNull($persisted);
        self::assertSame('Ada', $persisted->getGivenName());
        self::assertSame('Lovelace', $persisted->getFamilyName());
        self::assertSame('Ada Byron', $persisted->getDisplayName());
    }

    private function activeAccount(string $email): LocalAccount
    {
        $account = new LocalAccount($email);
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $hasher = $this->service(UserPasswordHasherInterface::class);
        $account->setPasswordHash($hasher->hashPassword($account, 'old account password'));
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    private function lifecycleWithEntityManager(EntityManagerInterface $entityManager): AccountLifecycleService
    {
        $this->authenticateAsDefaultOrganizationOwner();

        return new AccountLifecycleService(
            entityManager: $entityManager,
            accounts: $this->accounts,
            socialIdentities: $this->service(SocialIdentityRepository::class),
            workflows: $this->service(Registry::class),
            organizationAuthorization: $this->service(OrganizationAuthorizationService::class),
            organizationMembership: $this->service(OrganizationMembershipService::class),
            passwordHasher: $this->service(UserPasswordHasherInterface::class),
            passwordPolicy: $this->service(PasswordPolicy::class),
            tokens: $this->service(IdentityTokenManager::class),
            mailer: $this->service(IdentityMailer::class),
            audit: $this->service(IdentityAuditLogger::class),
            clock: $this->service(ClockInterface::class),
            legalPolicies: $this->service(LegalPolicyConfiguration::class),
            accountSettings: $this->service(AccountSettingsService::class),
            reauthentication: $this->service(AccountReauthenticationService::class),
            consentRetention: $this->service(LegalConsentRetentionPolicy::class),
            profilePhotos: $this->service(ProfilePhotoStorage::class),
            consents: $this->service(AccountLegalConsentRepository::class),
            auditEvents: $this->service(IdentityAuditEventRepository::class),
        );
    }

    private function authenticateAsDefaultOrganizationOwner(): LocalAccount
    {
        $owner = $this->service(OrganizationMembershipService::class)->defaultOrganization()->getOwnerAccount();
        $this->service(TokenStorageInterface::class)->setToken(
            new UsernamePasswordToken($owner, 'main', $owner->getRoles()),
        );

        return $owner;
    }

    private function sessionWithFreshStepUp(LocalAccount $account): SessionInterface
    {
        $session = new Session(new MockArraySessionStorage());
        $reauthentication = $this->service(AccountReauthenticationService::class);

        self::assertTrue($reauthentication->bindSuccessfulAuthentication($account, $session));
        self::assertTrue($reauthentication->hasFreshSensitiveStepUp($account, $session));

        return $session;
    }

    private function legalConsentAcknowledgement(): LegalConsentAcknowledgement
    {
        $policies = $this->service(LegalPolicyConfiguration::class);
        $terms = $policies->terms();
        $privacy = $policies->privacy();
        self::assertInstanceOf(LegalPolicy::class, $terms);
        self::assertInstanceOf(LegalPolicy::class, $privacy);

        return new LegalConsentAcknowledgement(
            true,
            $terms->url,
            true,
            $privacy->url,
        );
    }

    private function uniqueConstraintViolation(string $message): UniqueConstraintViolationException
    {
        $driverException = new class($message) extends AbstractException {
        };

        return new UniqueConstraintViolationException($driverException, null);
    }

    private function assertAccountCreationWasRolledBack(string $email, string $eventType): void
    {
        self::assertNull($this->accounts->findByEmail($email));

        $connection = $this->entityManager->getConnection();
        self::assertTrue(in_array($connection->fetchOne(
            'SELECT COUNT(*) FROM identity_tokens WHERE account_id IN (SELECT id FROM local_accounts WHERE email = :email)',
            ['email' => $email],
        ), [0, '0'], true));
        self::assertTrue(in_array($connection->fetchOne(
            'SELECT COUNT(*) FROM identity_audit_events WHERE account_id IN (SELECT id FROM local_accounts WHERE email = :email) AND event_type = :eventType',
            ['email' => $email, 'eventType' => $eventType],
        ), [0, '0'], true));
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
