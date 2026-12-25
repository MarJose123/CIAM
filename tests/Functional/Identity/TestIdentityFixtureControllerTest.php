<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountState;
use App\Identity\IdentityTokenManager;
use App\Identity\TokenPurpose;
use App\Repository\LocalAccountRepository;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Workflow\Registry;

final class TestIdentityFixtureControllerTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const DEFAULT_OWNER_EMAIL = 'test-organization-owner@example.test';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private LocalAccountRepository $accounts;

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

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;

        $accounts = static::getContainer()->get(LocalAccountRepository::class);
        self::assertInstanceOf(LocalAccountRepository::class, $accounts);
        $this->accounts = $accounts;
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testOwnerCanIssueOneUseHashedTokenForPendingStandaloneSignup(): void
    {
        $csrfToken = $this->loginAsDefaultOrganizationOwner();

        $account = $this->createAccount(
            sprintf('pending-%s@example.test', bin2hex(random_bytes(6))),
            AccountState::PendingVerification,
            null,
        );
        $tokens = static::getContainer()->get(IdentityTokenManager::class);
        self::assertInstanceOf(IdentityTokenManager::class, $tokens);
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $priorRawToken = $tokens->issue(
            $account,
            TokenPurpose::EmailVerification,
            $clock->now()->add(new \DateInterval('PT1H')),
        );
        $this->entityManager->flush();
        $priorToken = $tokens->findForConsumption($priorRawToken, TokenPurpose::EmailVerification);
        self::assertNotNull($priorToken);

        $this->postVerificationToken(['email' => '  '.strtoupper($account->getEmail()).'  '], $csrfToken);

        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        $rawToken = $this->responseJson()['token'] ?? null;
        self::assertIsString($rawToken);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $rawToken);

        $token = $tokens->findForConsumption($rawToken, TokenPurpose::EmailVerification);
        self::assertNotNull($token);
        self::assertSame(hash('sha256', $rawToken), $token->getTokenHash());
        self::assertNotSame($rawToken, $token->getTokenHash());
        self::assertNotNull($token->getIssuedAt());
        $lifetimeSeconds = $token->getExpiresAt()->getTimestamp() - intdiv($token->getIssuedAt(), 1_000_000);
        self::assertGreaterThanOrEqual(3600, $lifetimeSeconds);
        self::assertLessThanOrEqual(3601, $lifetimeSeconds);

        $priorConsumedAt = $this->entityManager->getConnection()->fetchOne(
            'SELECT consumed_at FROM identity_tokens WHERE token_hash = :tokenHash',
            ['tokenHash' => hash('sha256', $priorRawToken)],
        );
        self::assertNotFalse($priorConsumedAt);
        self::assertNotNull($priorConsumedAt);
        self::assertNotNull($tokens->consume($rawToken, TokenPurpose::EmailVerification, $clock->now()));
        self::assertNull($tokens->consume($rawToken, TokenPurpose::EmailVerification, $clock->now()));
    }

    public function testRejectsRequestsWithoutValidCsrfOrSameOrigin(): void
    {
        $csrfToken = $this->loginAsDefaultOrganizationOwner();
        $email = 'pending@example.test';

        $this->postVerificationToken(['email' => $email], 'invalid-token');
        self::assertResponseStatusCodeSame(403);

        $this->postVerificationToken(['email' => $email], $csrfToken, 'https://attacker.example');
        self::assertResponseStatusCodeSame(403);
    }

    public function testOnlyOrganizationOwnersCanUseTheFixture(): void
    {
        $nonOwner = $this->createAccount(
            sprintf('role-only-%s@example.test', bin2hex(random_bytes(6))),
            AccountState::Active,
        );
        $nonOwner->setRoles(['ROLE_ADMIN']);
        $this->entityManager->flush();
        $this->loginUser($this->client, $nonOwner);

        $this->postVerificationToken(['email' => 'missing@example.test'], $this->csrfToken());

        self::assertResponseStatusCodeSame(403);
    }

    public function testIneligibleAccountsAreNotDistinguishedFromMissingAccounts(): void
    {
        $csrfToken = $this->loginAsDefaultOrganizationOwner();
        $active = $this->createAccount('active@example.test', AccountState::Active);
        $invited = $this->createAccount('invited@example.test', AccountState::Invited);
        $assignedStandalone = $this->createAccount('assigned@example.test', AccountState::PendingVerification);
        $nonDefault = $this->createAccount('non-default@example.test', AccountState::PendingVerification, false);
        $socialSignup = $this->createAccount('social@example.test', AccountState::PendingVerification, true, false);
        $noFamilyName = $this->createAccount('no-family-name@example.test', AccountState::PendingVerification, true, true, null);
        foreach ([$active, $invited, $assignedStandalone, $nonDefault, $socialSignup, $noFamilyName] as $account) {
            $this->postVerificationToken(['email' => $account->getEmail()], $csrfToken);
            self::assertSame(404, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
            self::assertSame(['error' => 'verification_token_unavailable'], $this->responseJson());
        }

        $this->postVerificationToken(['email' => 'missing@example.test'], $csrfToken);
        self::assertResponseStatusCodeSame(404);
        self::assertSame(['error' => 'verification_token_unavailable'], $this->responseJson());

        $this->postVerificationToken(['email' => str_repeat('a', 245).'@example.test'], $csrfToken);
        self::assertResponseStatusCodeSame(422);
        self::assertSame(['error' => 'invalid_request'], $this->responseJson());
    }

    private function defaultOrganizationOwner(): LocalAccount
    {
        $owner = $this->accounts->findByEmail(self::DEFAULT_OWNER_EMAIL);
        self::assertNotNull($owner);

        return $owner;
    }

    private function loginAsDefaultOrganizationOwner(): string
    {
        $owner = $this->defaultOrganizationOwner();
        self::assertNotContains('ROLE_ADMIN', $owner->getRoles());
        $owner->setRoles(['ROLE_ADMIN']);
        $this->entityManager->flush();
        $this->loginUser($this->client, $owner);

        $csrfToken = $this->csrfToken();

        return $csrfToken;
    }

    private function createAccount(
        string $email,
        AccountState $state,
        ?bool $inDefaultOrganization = true,
        bool $hasLocalPassword = true,
        ?string $familyName = 'Applicant',
    ): LocalAccount {
        $account = new LocalAccount($email);
        if ($familyName !== null) {
            $account->setRegistrationNames('Test', $familyName);
        }

        if ($inDefaultOrganization === true) {
            OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        } elseif ($inDefaultOrganization === false) {
            $account->assignOrganization($this->createNonDefaultOrganization());
        }

        if ($hasLocalPassword) {
            $account->setPasswordHash('test-password-hash');
        }

        if ($state === AccountState::PendingVerification) {
            $workflows = static::getContainer()->get(Registry::class);
            self::assertInstanceOf(Registry::class, $workflows);
            $workflows->get($account, 'identity_account')->apply($account, 'self_signup');
        } else {
            $account->setWorkflowState($state->value);
        }

        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    private function createNonDefaultOrganization(): Organization
    {
        $owner = new LocalAccount(sprintf('other-owner-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $owner);
        $owner->setWorkflowState(AccountState::Active->value);
        $this->entityManager->persist($owner);
        $this->entityManager->flush();

        $organization = new Organization('Other Organization', $owner);
        $owner->assignOrganization($organization);
        $this->entityManager->persist($organization);
        $this->entityManager->flush();

        return $organization;
    }

    private function csrfToken(): string
    {
        $this->client->request('GET', '/_test/clock');
        self::assertResponseIsSuccessful();
        $csrfToken = $this->responseJson()['csrf_token'] ?? null;
        self::assertIsString($csrfToken);

        return $csrfToken;
    }

    /** @param array<string, mixed> $payload */
    private function postVerificationToken(array $payload, string $csrfToken, ?string $origin = null): void
    {
        $payload['_csrf_token'] = $csrfToken;
        $requestOrigin = $this->client->getRequest()->getSchemeAndHttpHost();
        $origin ??= $requestOrigin;
        $this->client->request('POST', '/_test/identity/verification-token', $payload, [], [
            'HTTP_ORIGIN' => $origin,
            'HTTP_SEC_FETCH_SITE' => $origin === $requestOrigin ? 'same-origin' : 'cross-site',
        ]);
    }

    /** @return array<string, mixed> */
    private function responseJson(): array
    {
        $data = json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        /* @var array<string, mixed> $data */
        return $data;
    }
}
