<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountState;
use App\Identity\LegalConsentRetentionPolicy;
use App\Identity\OrganizationRetentionService;
use App\Repository\IdentityAuditEventRepository;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Clock\DatePoint;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class OrganizationRetentionControllerTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const PASSWORD = 'a sufficiently long retention test password';
    private const PREVIEW_SESSION_KEY = '_organization_audit_retention_preview';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private ClockInterface $clock;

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
        $this->clock = $this->service(ClockInterface::class);
        $this->client->setServerParameter('REMOTE_ADDR', sprintf('198.51.100.%d', random_int(10, 240)));
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testPreviewPostRedirectsAndGetRendersTheOriginalConfirmationSummary(): void
    {
        [$owner, $organization] = $this->createOwner();
        $this->loginUser($this->client, $owner);
        $oldEventTime = $this->clock->now()->sub(new \DateInterval('P31D'));
        $this->entityManager->persist(new IdentityAuditEvent(
            $owner,
            'account.password_changed',
            $oldEventTime,
            $organization,
        ));
        $this->entityManager->flush();

        $this->client->request('GET', '/admin/accounts/retention');
        self::assertResponseIsSuccessful();
        $csrfToken = $this->client->getCrawler()
            ->filterXPath('//form[@action="/admin/accounts/retention/preview"]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/admin/accounts/retention/preview', [
            'days' => '30',
            'current_password' => self::PASSWORD,
            '_csrf_token' => $csrfToken,
        ]);

        self::assertResponseRedirects('/admin/accounts/retention', 303);
        $storedPreview = $this->client->getRequest()->getSession()->get(self::PREVIEW_SESSION_KEY);
        self::assertIsArray($storedPreview);
        self::assertSame(1, $storedPreview['event_count'] ?? null);
        self::assertIsInt($storedPreview['created_at'] ?? null);

        $ownerId = $owner->getId();
        $organizationId = $organization->getId();
        self::assertNotNull($ownerId);
        self::assertNotNull($organizationId);
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $managedOwner = $this->entityManager->find(LocalAccount::class, $ownerId);
        $managedOrganization = $this->entityManager->find(Organization::class, $organizationId);
        self::assertInstanceOf(LocalAccount::class, $managedOwner);
        self::assertInstanceOf(Organization::class, $managedOrganization);
        $this->entityManager->persist(new IdentityAuditEvent(
            $managedOwner,
            'account.password_changed',
            $oldEventTime,
            $managedOrganization,
        ));
        $this->entityManager->flush();

        $this->client->followRedirect();

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('[aria-labelledby="confirm-title"] p', 'would expire 1 audit events');
        self::assertSame(
            $storedPreview,
            $this->client->getRequest()->getSession()->get(self::PREVIEW_SESSION_KEY),
        );
    }

    public function testIndexClearsAnExpiredPreviewInsteadOfRenewingIt(): void
    {
        [$owner] = $this->createOwner();
        $this->loginUser($this->client, $owner);
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $session->set(self::PREVIEW_SESSION_KEY, [
            'organization_id' => $owner->getOrganization()->getId(),
            'owner_id' => $owner->getId(),
            'days' => 30,
            'event_count' => 1,
            'created_at' => $this->clock->now()->getTimestamp() - 301,
        ]);
        $session->save();

        $this->client->request('GET', '/admin/accounts/retention');

        self::assertResponseIsSuccessful();
        self::assertSelectorNotExists('[aria-labelledby="confirm-title"]');
        self::assertArrayNotHasKey(self::PREVIEW_SESSION_KEY, $this->client->getRequest()->getSession()->all());
    }

    public function testConfirmDeletesExpiredAuditEventsUsingDatePointCutoff(): void
    {
        [$owner, $organization] = $this->createOwner();
        $cutoff = $this->clock->now()->sub(new \DateInterval('P30D'));
        self::assertInstanceOf(DatePoint::class, $cutoff);
        $this->entityManager->persist(new IdentityAuditEvent(
            $owner,
            'account.password_changed',
            $cutoff->sub(new \DateInterval('PT1S')),
            $organization,
        ));
        $this->entityManager->flush();
        $this->loginUser($this->client, $owner);

        $this->client->request('GET', '/admin/accounts/retention');
        $previewCsrfToken = $this->client->getCrawler()
            ->filterXPath('//form[@action="/admin/accounts/retention/preview"]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($previewCsrfToken);

        $this->client->request('POST', '/admin/accounts/retention/preview', [
            'days' => '30',
            'current_password' => self::PASSWORD,
            '_csrf_token' => $previewCsrfToken,
        ]);
        self::assertResponseRedirects('/admin/accounts/retention', 303);
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();

        $confirmCsrfToken = $this->client->getCrawler()
            ->filterXPath('//form[@action="/admin/accounts/retention/confirm"]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($confirmCsrfToken);

        $this->client->request('POST', '/admin/accounts/retention/confirm', [
            'days' => '30',
            'confirmation' => 'DELETE EXPIRED AUDIT EVENTS',
            'current_password' => self::PASSWORD,
            '_csrf_token' => $confirmCsrfToken,
        ]);

        self::assertResponseRedirects('/admin/accounts/retention', 303);
        $organizationId = $organization->getId();
        self::assertNotNull($organizationId);
        self::assertSame(30, filter_var(
            $this->entityManager->getConnection()->fetchOne(
                'SELECT audit_retention_days FROM organizations WHERE id = :organization_id',
                ['organization_id' => $organizationId],
            ),
            FILTER_VALIDATE_INT,
        ));
        self::assertSame(0, $this->service(IdentityAuditEventRepository::class)
            ->countExpiredForOrganization($organization, $cutoff));
    }

    public function testConfirmationRemainsCsrfValidAfterRealSignInAndPreviewSessionMigration(): void
    {
        [$owner, $organization] = $this->createOwner();
        $this->client->request('GET', '/signin');
        $signInCsrfToken = $this->client->getCrawler()
            ->filter('input[name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($signInCsrfToken);

        $this->client->request('POST', '/signin', [
            'email' => $owner->getEmail(),
            'password' => self::PASSWORD,
            '_csrf_token' => $signInCsrfToken,
        ]);
        self::assertResponseRedirects('/');

        $sessionIdBeforePreview = $this->client->getRequest()->getSession()->getId();
        $this->client->request('GET', '/admin/accounts/retention');
        self::assertResponseIsSuccessful();
        $previewCsrfToken = $this->client->getCrawler()
            ->filterXPath('//form[@action="/admin/accounts/retention/preview"]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($previewCsrfToken);

        $this->client->request('POST', '/admin/accounts/retention/preview', [
            'days' => '30',
            'current_password' => self::PASSWORD,
            '_csrf_token' => $previewCsrfToken,
        ]);
        self::assertResponseRedirects('/admin/accounts/retention', 303);
        self::assertNotSame($sessionIdBeforePreview, $this->client->getRequest()->getSession()->getId());

        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        $confirmCsrfToken = $this->client->getCrawler()
            ->filterXPath('//form[@action="/admin/accounts/retention/confirm"]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($confirmCsrfToken);

        $this->client->request('POST', '/admin/accounts/retention/confirm', [
            'days' => '30',
            'confirmation' => 'DELETE EXPIRED AUDIT EVENTS',
            'current_password' => self::PASSWORD,
            '_csrf_token' => $confirmCsrfToken,
        ]);

        self::assertResponseRedirects('/admin/accounts/retention', 303);
        $organizationId = $organization->getId();
        self::assertNotNull($organizationId);
        self::assertSame(30, filter_var(
            $this->entityManager->getConnection()->fetchOne(
                'SELECT audit_retention_days FROM organizations WHERE id = :organization_id',
                ['organization_id' => $organizationId],
            ),
            FILTER_VALIDATE_INT,
        ));
    }

    public function testSweepDeletesExpiredOrganizationAndUnattributedEventsAndConsentEvidence(): void
    {
        [$owner, $organization] = $this->createOwner();
        $oldEventTime = new DatePoint('2020-01-01 00:00:00 UTC');
        $this->entityManager->persist(new IdentityAuditEvent(
            $owner,
            'account.password_changed',
            $oldEventTime,
            $organization,
        ));
        $this->entityManager->persist(new IdentityAuditEvent(
            null,
            'account.authentication_failed',
            $oldEventTime,
        ));
        $this->entityManager->persist(new IdentityAuditEvent(
            null,
            'account.authentication_failed',
            $this->clock->now()->modify('-364 days'),
        ));
        $consent = new AccountLegalConsent(
            $owner,
            $organization,
            'terms',
            'v1',
            $oldEventTime,
            'privacy',
            'v1',
            $oldEventTime,
        );
        $consent->detachAccount();
        $this->entityManager->persist($consent);
        $this->entityManager->flush();

        static::getContainer()->set(LegalConsentRetentionPolicy::class, new LegalConsentRetentionPolicy('365'));
        $summary = $this->service(OrganizationRetentionService::class)->sweepExpired();

        self::assertSame(2, $summary['audit_events_deleted']);
        self::assertSame(1, $summary['consent_evidence_deleted']);
        self::assertTrue($summary['consent_retention_configured']);
        self::assertSame(1, filter_var(
            $this->entityManager->getConnection()->fetchOne(
                'SELECT COUNT(*) FROM identity_audit_events WHERE organization_id IS NULL AND account_id IS NULL',
            ),
            FILTER_VALIDATE_INT,
        ));
    }

    /** @return array{LocalAccount, Organization} */
    private function createOwner(): array
    {
        $owner = new LocalAccount(sprintf('retention-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $owner);
        $owner->setWorkflowState(AccountState::Active->value);
        $owner->setRoles(['ROLE_USER']);
        $owner->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($owner, self::PASSWORD));
        $this->entityManager->persist($owner);
        $this->entityManager->flush();

        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Retention Test Organization');

        return [$owner, $organization];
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
