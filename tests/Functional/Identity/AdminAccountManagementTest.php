<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountState;
use App\Repository\LocalAccountRepository;
use App\Repository\OrganizationRepository;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final class AdminAccountManagementTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;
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

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = $this->service(LocalAccountRepository::class);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testDirectoryRequiresAuthenticationAndShowsMembersOnlyTheirVerifiedOwner(): void
    {
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseRedirects('/signin');
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->accounts = $this->service(LocalAccountRepository::class);

        $defaultOrganization = $this->service(OrganizationRepository::class)->findDefault();
        self::assertInstanceOf(Organization::class, $defaultOrganization);
        $owner = $defaultOrganization->getOwnerAccount();
        self::assertTrue($owner->isActive());
        $owner->markPrimaryEmailVerified(new \DateTimeImmutable());
        $this->entityManager->flush();

        foreach (['ROLE_USER', 'ROLE_ADMIN', 'ROLE_SUPER_ADMIN'] as $role) {
            $account = $this->createAccount(AccountState::Active, $role);
            $this->loginUser($this->client, $account);
            $crawler = $this->client->request('GET', '/admin/accounts');

            self::assertResponseIsSuccessful();
            self::assertStringContainsString($owner->getEmail(), $crawler->html());
            self::assertStringNotContainsString($account->getEmail(), $crawler->html());
            self::assertSelectorTextContains('[data-slot="alert-title"]', 'Read-only directory');
            $this->client->getCookieJar()->clear();
        }
    }

    public function testMemberDirectoryRequiresVerifiedPrimaryEmailFromOrganizationOwner(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Verified Email Organization');
        $member = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $member->assignOrganization($organization);
        $this->entityManager->flush();
        $ownerId = $owner->getId();
        self::assertNotNull($ownerId);

        $this->loginUser($this->client, $member);
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseStatusCodeSame(403);
        self::assertStringNotContainsString($owner->getEmail(), (string) $this->client->getResponse()->getContent());

        $owner->markPrimaryEmailVerified(new \DateTimeImmutable());
        $this->entityManager->flush();
        $crawler = $this->client->request('GET', '/admin/accounts');
        self::assertResponseIsSuccessful();
        self::assertStringContainsString($owner->getEmail(), $crawler->html());

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $managedOwner = $this->entityManager->find(LocalAccount::class, $ownerId);
        self::assertInstanceOf(LocalAccount::class, $managedOwner);
        $managedOwner->setEmail($this->email('changed-owner'));
        $this->entityManager->flush();
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseStatusCodeSame(403);
    }

    public function testOwnerDirectoryIsScopedAndIncludesOwnerManagementActions(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Owner Organization');
        $member = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $member->assignOrganization($owner->getOrganization());
        $outsideOwner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $outsideOwner, 'Outside Organization');
        $outsideMember = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $outsideMember->assignOrganization($outsideOwner->getOrganization());
        $this->entityManager->flush();

        $this->loginUser($this->client, $owner);
        $crawler = $this->client->request('GET', '/admin/accounts');

        self::assertResponseIsSuccessful();
        self::assertStringContainsString($owner->getEmail(), $crawler->html());
        self::assertStringContainsString($member->getEmail(), $crawler->html());
        self::assertStringNotContainsString($outsideOwner->getEmail(), $crawler->html());
        self::assertStringNotContainsString($outsideMember->getEmail(), $crawler->html());

        $memberId = $member->getId();
        $ownerId = $owner->getId();
        self::assertNotNull($memberId);
        self::assertNotNull($ownerId);
        self::assertSelectorTextContains(sprintf('article[aria-labelledby="account-%d-name"]', $memberId), 'Active');
        self::assertSelectorExists('form[action="/admin/accounts/invite"]');
        self::assertSelectorExists('form[action="/admin/accounts/provision"]');
        self::assertSelectorExists(sprintf('form[action="/admin/accounts/%d/email"]', $memberId));
        self::assertSelectorExists(sprintf('form[action="/admin/accounts/%d/disable"]', $memberId));
        self::assertSelectorNotExists(sprintf('form[action="/admin/accounts/%d/disable"]', $ownerId));
    }

    public function testRepositoryAndDirectServiceCallsRejectCrossOrganizationMembers(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Service Owner Organization');
        $outsideOwner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $outsideOwner, 'Service Outside Organization');
        $outsideMember = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $outsideMember->assignOrganization($outsideOwner->getOrganization());
        $this->entityManager->flush();
        $outsideId = $outsideMember->getId();
        self::assertNotNull($outsideId);

        self::assertNull($this->accounts->findMemberOfOwnerById($owner, $outsideId));
        $this->loginUser($this->client, $owner);
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseIsSuccessful();
        $session = $this->client->getRequest()->getSession();
        $reauthentication = $this->service(AccountReauthenticationService::class);
        self::assertTrue($reauthentication->hasFreshSensitiveStepUp($owner, $session));

        try {
            $this->service(AccountLifecycleService::class)->disable($owner, $outsideMember, $session);
            self::fail('A directory owner must not mutate a foreign organization member.');
        } catch (AccessDeniedException) {
            self::assertSame(AccountState::Active, $outsideMember->getState());
            self::assertTrue($this->entityManager->isOpen());
        }

        try {
            $this->service(AccountLifecycleService::class)->disable($owner, $owner, $session);
            self::fail('A directory owner must not mutate their own account through member management.');
        } catch (AccessDeniedException) {
            self::assertSame(AccountState::Active, $owner->getState());
            self::assertTrue($this->entityManager->isOpen());
        }
    }

    public function testGlobalRolesCannotMutateAndLegacyOwnerActionsAreGone(): void
    {
        $outsideOwner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $outsideOwner, 'Outside Global Role Organization');
        $outsideMember = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $outsideMember->assignOrganization($outsideOwner->getOrganization());
        $this->entityManager->flush();
        $outsideMemberId = $outsideMember->getId();
        self::assertNotNull($outsideMemberId);

        foreach (['ROLE_ADMIN', 'ROLE_SUPER_ADMIN'] as $role) {
            $organizationOwner = $this->createAccount(AccountState::Active, 'ROLE_USER');
            $organizationOwner->markPrimaryEmailVerified(new \DateTimeImmutable());
            OrganizationAccountFixture::makeOwner($this->entityManager, $organizationOwner, $role.' Owner Organization');
            $organization = $this->service(OrganizationRepository::class)->findOwnedBy($organizationOwner);
            self::assertInstanceOf(Organization::class, $organization);
            $administrator = $this->createAccount(AccountState::Active, $role);
            $administrator->assignOrganization($organization);
            $this->entityManager->flush();
            $this->loginUser($this->client, $administrator);
            $crawler = $this->client->request('GET', '/admin/accounts');
            self::assertResponseIsSuccessful();
            self::assertStringContainsString($organizationOwner->getEmail(), $crawler->html());
            self::assertStringNotContainsString($outsideOwner->getEmail(), $crawler->html());
            self::assertStringNotContainsString($outsideMember->getEmail(), $crawler->html());
            self::assertSelectorTextContains('[data-slot="alert-title"]', 'Read-only directory');
            $session = $this->client->getRequest()->getSession();
            $reauthentication = $this->service(AccountReauthenticationService::class);
            self::assertTrue($reauthentication->hasFreshSensitiveStepUp($administrator, $session));

            foreach ([
                '/admin/accounts/invite',
                '/admin/accounts/provision',
                sprintf('/admin/accounts/%d/email', $outsideMemberId),
                sprintf('/admin/accounts/%d/activate', $outsideMemberId),
                sprintf('/admin/accounts/%d/disable', $outsideMemberId),
            ] as $path) {
                $this->client->request('POST', $path);
                self::assertResponseStatusCodeSame(403);
            }

            $inviteEmail = $this->email('forbidden-invite');
            try {
                $this->service(AccountLifecycleService::class)->invite($administrator, $inviteEmail, $session);
                self::fail(sprintf('%s must not invoke account mutations.', $role));
            } catch (AccessDeniedException) {
                self::assertNull($this->accounts->findByEmail($inviteEmail));
            }

            $provisionEmail = $this->email('forbidden-provision');
            try {
                $this->service(AccountLifecycleService::class)->provision(
                    $administrator,
                    $provisionEmail,
                    'Blocked',
                    'Provisioning',
                    'a sufficiently long provision password',
                    $session,
                );
                self::fail(sprintf('%s must not provision accounts without organization ownership.', $role));
            } catch (AccessDeniedException) {
                self::assertNull($this->accounts->findByEmail($provisionEmail));
            }

            $this->client->restart();
        }

        self::assertSame(AccountState::Active, $this->accounts->find($outsideMemberId)?->getState());
    }

    public function testOrganizationOwnerIsAMemberAndOwnsOnlyOneOrganization(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Unique Owner Organization');

        $organizations = $this->service(OrganizationRepository::class);
        self::assertSame($owner->getId(), $organizations->findOwnedBy($owner)?->getOwnerAccount()->getId());
        self::assertSame([$owner->getId()], array_map(
            static fn (LocalAccount $member): ?int => $member->getId(),
            $this->accounts->findMembersOfOwner($owner),
        ));
        self::assertNotContains('ROLE_SUPER_ADMIN', $owner->getRoles());

        $ownerId = $owner->getId();
        self::assertNotNull($ownerId);
        $this->expectException(UniqueConstraintViolationException::class);
        $this->entityManager->getConnection()->insert('organizations', [
            'name' => 'Duplicate Owner Organization',
            'owner_account_id' => $ownerId,
            'is_default' => false,
        ], [
            'is_default' => Types::BOOLEAN,
        ]);
    }

    public function testAdministratorBootstrapCommandIsAuditedIdempotentAndRequiresActiveAccount(): void
    {
        $active = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $activeEmail = $active->getEmail();
        $command = $this->commandTester();

        self::assertSame(Command::SUCCESS, $command->execute(['email' => strtoupper($activeEmail)]));
        self::assertStringContainsString('trusted shell', $command->getDisplay());
        self::assertContains('ROLE_ADMIN', $active->getRoles());
        self::assertCount(1, $this->auditEvents($active));

        self::assertSame(Command::SUCCESS, $command->execute(['email' => $activeEmail]));
        self::assertCount(1, $this->auditEvents($active));

        self::assertSame(Command::FAILURE, $command->execute(['email' => $this->email('missing')]));

        $disabled = $this->createAccount(AccountState::Disabled, 'ROLE_USER');
        self::assertSame(Command::FAILURE, $command->execute(['email' => $disabled->getEmail()]));
        self::assertNotContains('ROLE_ADMIN', $disabled->getRoles());
        self::assertCount(0, $this->auditEvents($disabled));
    }

    private function createAccount(AccountState $state, string $role): LocalAccount
    {
        $account = new LocalAccount($this->email('account'));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState($state->value);
        $account->setRoles([$role]);
        $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($account, 'a sufficiently long test password'));
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    private function email(string $purpose): string
    {
        return sprintf('%s-%s@example.test', $purpose, bin2hex(random_bytes(6)));
    }

    private function commandTester(): CommandTester
    {
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        return new CommandTester((new Application($kernel))->find('app:account:grant-admin'));
    }

    /** @return list<IdentityAuditEvent> */
    private function auditEvents(LocalAccount $account): array
    {
        $events = $this->entityManager->getRepository(IdentityAuditEvent::class)->findBy([
            'account' => $account,
            'eventType' => 'account.admin_granted',
        ]);

        /* @var list<IdentityAuditEvent> $events */
        return $events;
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
