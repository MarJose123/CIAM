<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountState;
use App\Identity\LegalConsentRetentionPolicy;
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
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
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
            self::assertSelectorTextContains('[data-slot="alert"][role="status"]', 'Read-only directory');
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

    public function testOwnerDirectorySearchIsScopedPaginatedAndPreservedAcrossActions(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Search Organization');
        $members = [];
        for ($index = 0; $index < 11; ++$index) {
            $member = $this->createAccount(AccountState::Active, 'ROLE_USER');
            $member->assignOrganization($organization);
            $member->setDisplayName(sprintf('Needle Member %02d', $index));
            $members[] = $member;
        }

        $outsideOwner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $outsideOrganization = OrganizationAccountFixture::makeOwner($this->entityManager, $outsideOwner, 'Outside Search Organization');
        $outsideMember = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $outsideMember->assignOrganization($outsideOrganization);
        $outsideMember->setDisplayName('Needle Outside Member');
        $this->entityManager->flush();

        $this->loginUser($this->client, $owner);
        $crawler = $this->client->request('GET', '/admin/accounts?q=needle');

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#member-result-count', '11 accounts matching “needle”');
        self::assertSelectorCount(10, 'section[aria-labelledby="members-title"] article');
        self::assertStringNotContainsString($outsideMember->getEmail(), $crawler->html());
        self::assertSame(
            '/admin/accounts?q=needle&page=2',
            $crawler->filter('nav[aria-label="Organization members pages"] a[aria-label="Page 2"]')->attr('href'),
        );

        $crawler = $this->client->request('GET', '/admin/accounts?q=needle&page=2');
        self::assertResponseIsSuccessful();
        self::assertSelectorCount(1, 'section[aria-labelledby="members-title"] article');
        self::assertStringContainsString($members[10]->getEmail(), $crawler->html());
        self::assertSelectorExists('nav[aria-label="Organization members pages"] [aria-current="page"]');

        $memberId = $members[10]->getId();
        self::assertNotNull($memberId);
        $csrfToken = $crawler->filter(sprintf('form[action="/admin/accounts/%d/disable"] input[name="_csrf_token"]', $memberId))->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', sprintf('/admin/accounts/%d/disable', $memberId), [
            '_csrf_token' => $csrfToken,
            '_search' => 'needle',
            '_page' => '2',
            'current_password' => 'a sufficiently long test password',
        ]);
        self::assertResponseRedirects('/admin/accounts?q=needle&page=2', Response::HTTP_SEE_OTHER);

        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains(sprintf('article[aria-labelledby="account-%d-name"]', $memberId), 'Disabled');
        self::assertSelectorExists('nav[aria-label="Organization members pages"] [aria-current="page"]');

        $emailSearch = http_build_query(['q' => $members[0]->getEmail()]);
        $crawler = $this->client->request('GET', '/admin/accounts?'.$emailSearch);
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#member-result-count', '1 account matching');
        self::assertSelectorCount(1, 'section[aria-labelledby="members-title"] article');
        self::assertStringContainsString($members[0]->getEmail(), $crawler->html());
        self::assertStringNotContainsString($outsideMember->getEmail(), $crawler->html());
    }

    public function testDirectoryClampsPageAndDistinguishesNoSearchMatches(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Directory Boundary Organization');
        $this->loginUser($this->client, $owner);

        $crawler = $this->client->request('GET', '/admin/accounts?page=999');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#member-result-count', '1 account');
        self::assertSelectorCount(1, 'section[aria-labelledby="members-title"] article');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"]');

        $crawler = $this->client->request('GET', '/admin/accounts?q=no-such-account');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#member-result-count', '0 accounts matching “no-such-account”');
        self::assertSelectorTextContains('section[aria-labelledby="members-title"]', 'No organization accounts match your search.');
        self::assertSelectorNotExists('section[aria-labelledby="members-title"] article');
        self::assertStringNotContainsString($owner->getEmail(), $crawler->html());
    }

    public function testFormErrorsAreAssociatedAndOnlySafeValuesAreRepopulated(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Form Feedback Organization');
        $member = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $member->assignOrganization($organization);
        $member->setDisplayName('Target Member');
        $this->entityManager->flush();
        $this->client->setServerParameter('REMOTE_ADDR', sprintf('198.51.100.%d', random_int(10, 240)));
        $this->loginUser($this->client, $owner);

        $this->client->request('GET', '/admin/accounts');
        $secretCsrfValue = 'csrf-value-that-must-not-be-reflected';
        $secretPassword = 'current-password-that-must-not-be-reflected';
        $submittedEmail = '<script>alert(1)</script>@example.test';
        $crawler = $this->client->request('POST', '/admin/accounts/invite', [
            '_csrf_token' => $secretCsrfValue,
            'email' => $submittedEmail,
            'current_password' => $secretPassword,
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        self::assertSelectorTextContains('#invite-error', 'Your invitation could not be submitted');
        self::assertSelectorTextContains('#invite-error', 'Reload the page and try again.');
        self::assertSelectorNotExists('#provision-error');
        self::assertSame('invite-error', $crawler->filter('form[action="/admin/accounts/invite"]')->attr('aria-describedby'));
        self::assertNull($crawler->filter('#invite-email')->attr('aria-invalid'));
        self::assertSame('invite-email-help', $crawler->filter('#invite-email')->attr('aria-describedby'));
        self::assertSame($submittedEmail, $crawler->filter('#invite-email')->attr('value'));
        self::assertNull($crawler->filter('#invite-current-password')->attr('value'));
        self::assertNull($crawler->filter('#invite-current-password')->attr('aria-invalid'));
        self::assertNull($crawler->filter('#invite-current-password')->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertStringNotContainsString($secretCsrfValue, $crawler->html());
        self::assertStringNotContainsString($secretPassword, $crawler->html());
        self::assertStringNotContainsString($submittedEmail, $crawler->html());

        $csrfToken = $crawler->filter('form[action="/admin/accounts/invite"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', '/admin/accounts/invite', [
            '_csrf_token' => $csrfToken,
            'email' => 'invalid-invite-address',
            'current_password' => 'a sufficiently long test password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorNotExists('#invite-error');
        self::assertSelectorExists('#invite-email[aria-invalid="true"]');
        self::assertSame('invite-email-help invite-email-error', $this->client->getCrawler()->filter('#invite-email')->attr('aria-describedby'));
        self::assertSame('Enter a valid email address.', $this->client->getCrawler()->filter('#invite-email-error')->text());
        self::assertNull($this->client->getCrawler()->filter('#invite-current-password')->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter('#invite-current-password')->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertNull($this->client->getCrawler()->filter('form[action="/admin/accounts/invite"]')->attr('aria-describedby'));

        $this->client->request('POST', '/admin/accounts/invite', [
            '_csrf_token' => $csrfToken,
            'email' => 'invite-step-up@example.test',
            'current_password' => 'wrong invite password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSame('true', $this->client->getCrawler()->filter('#invite-current-password')->attr('aria-invalid'));
        self::assertSame('invite-error', $this->client->getCrawler()->filter('#invite-current-password')->attr('aria-describedby'));
        self::assertSame('invite-error', $this->client->getCrawler()->filter('form[action="/admin/accounts/invite"]')->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));

        $csrfToken = $this->client->getCrawler()->filter('form[action="/admin/accounts/provision"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $provisionPassword = 'S3c!7x';
        $this->client->request('POST', '/admin/accounts/provision', [
            '_csrf_token' => $csrfToken,
            'email' => 'invalid-provision-address',
            'given_name' => '',
            'family_name' => 'Safe Family',
            'password' => $provisionPassword,
            'current_password' => 'a sufficiently long test password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorNotExists('#provision-error');
        self::assertSelectorExists('#provision-email[aria-invalid="true"]');
        self::assertSelectorExists('#provision-given-name[aria-invalid="true"]');
        self::assertSelectorExists('#provision-password[aria-invalid="true"]');
        self::assertNull($this->client->getCrawler()->filter('#provision-family-name')->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter('#provision-current-password')->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter('#provision-current-password')->attr('aria-describedby'));
        self::assertSame('provision-email-error', $this->client->getCrawler()->filter('#provision-email')->attr('aria-describedby'));
        self::assertSame('provision-given-name-error', $this->client->getCrawler()->filter('#provision-given-name')->attr('aria-describedby'));
        self::assertSame('provision-password-help provision-password-error', $this->client->getCrawler()->filter('#provision-password')->attr('aria-describedby'));
        self::assertNull($this->client->getCrawler()->filter('#provision-family-name')->attr('aria-describedby'));
        self::assertNull($this->client->getCrawler()->filter('form[action="/admin/accounts/provision"]')->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertSelectorNotExists('#invite-error');
        self::assertSame('invalid-provision-address', $this->client->getCrawler()->filter('#provision-email')->attr('value'));
        self::assertSame('', $this->client->getCrawler()->filter('#provision-given-name')->attr('value'));
        self::assertSame('Safe Family', $this->client->getCrawler()->filter('#provision-family-name')->attr('value'));
        self::assertNull($this->client->getCrawler()->filter('#provision-password')->attr('value'));
        self::assertNull($this->client->getCrawler()->filter('#provision-current-password')->attr('value'));
        self::assertStringNotContainsString($provisionPassword, (string) $this->client->getResponse()->getContent());

        $this->client->request('POST', '/admin/accounts/provision', [
            '_csrf_token' => $csrfToken,
            'email' => 'provision-step-up@example.test',
            'given_name' => 'Safe',
            'family_name' => 'Person',
            'password' => 'a sufficiently long initial password',
            'current_password' => 'wrong provision password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSame('true', $this->client->getCrawler()->filter('#provision-current-password')->attr('aria-invalid'));
        self::assertSame('provision-error', $this->client->getCrawler()->filter('#provision-current-password')->attr('aria-describedby'));
        self::assertSame('provision-error', $this->client->getCrawler()->filter('form[action="/admin/accounts/provision"]')->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));

        $memberId = $member->getId();
        self::assertNotNull($memberId);
        $this->client->request('POST', sprintf('/admin/accounts/%d/disable', $memberId), [
            '_csrf_token' => 'invalid-row-action-csrf',
            'current_password' => $secretPassword,
            '_search' => 'target',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        self::assertSelectorExists(sprintf('article[aria-labelledby="account-%d-name"] #account-%d-state-error[role="alert"]', $memberId, $memberId));
        self::assertSame(sprintf('account-%d-state-error', $memberId), $this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/disable"]', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertSelectorNotExists('#form-error');
        self::assertStringNotContainsString('invalid-row-action-csrf', (string) $this->client->getResponse()->getContent());
        self::assertStringNotContainsString($secretPassword, (string) $this->client->getResponse()->getContent());

        $csrfToken = $this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/disable"] input[name="_csrf_token"]', $memberId))->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', sprintf('/admin/accounts/%d/disable', $memberId), [
            '_csrf_token' => $csrfToken,
            'current_password' => 'wrong status password must not be echoed',
            '_search' => 'target',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists(sprintf('#account-%d-state-error[role="alert"]', $memberId));
        self::assertSelectorTextContains(sprintf('#account-%d-state-error', $memberId), 'Check your current password and re-enter it.');
        self::assertSame(sprintf('account-%d-state-error', $memberId), $this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/disable"]', $memberId))->attr('aria-describedby'));
        self::assertSame('true', $this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-invalid'));
        self::assertSame(sprintf('account-%d-state-error', $memberId), $this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertStringNotContainsString('wrong status password must not be echoed', (string) $this->client->getResponse()->getContent());

        $ownerId = $owner->getId();
        self::assertNotNull($ownerId);
        $ownerLimiter = static::getContainer()->get('limiter.identity_owner_lifecycle');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ownerLimiter);
        $limiter = $ownerLimiter->create('owner:disable:'.$ownerId);
        $limiter->reset();
        $limiter->consume(10);
        $this->client->request('POST', sprintf('/admin/accounts/%d/disable', $memberId), [
            '_csrf_token' => $csrfToken,
            '_search' => 'target',
            '_page' => '1',
        ]);
        $limiter->reset();

        self::assertResponseStatusCodeSame(Response::HTTP_TOO_MANY_REQUESTS);
        self::assertSelectorTextContains(sprintf('#account-%d-state-error', $memberId), 'Wait before trying again.');
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-invalid'));
        self::assertMatchesRegularExpression('/\A[1-9]\d*\z/', (string) $this->client->getResponse()->headers->get('Retry-After'));

        $ownerIpLimiter = static::getContainer()->get('limiter.identity_owner_lifecycle_ip');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ownerIpLimiter);
        $ipLimiter = $ownerIpLimiter->create($this->client->getRequest()->getClientIp() ?? 'unknown');
        $ipLimiter->reset();
        $ipLimiter->consume(30);
        $this->client->request('POST', sprintf('/admin/accounts/%d/disable', $memberId), [
            '_csrf_token' => $csrfToken,
            '_search' => 'target',
            '_page' => '1',
        ]);
        $ipLimiter->reset();

        self::assertResponseStatusCodeSame(Response::HTTP_TOO_MANY_REQUESTS);
        self::assertMatchesRegularExpression('/\A[1-9]\d*\z/', (string) $this->client->getResponse()->headers->get('Retry-After'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-state-password', $memberId))->attr('aria-describedby'));
    }

    public function testEmailAndDeleteErrorsOnlyMarkInvalidFields(): void
    {
        static::getContainer()->set(LegalConsentRetentionPolicy::class, new LegalConsentRetentionPolicy('365'));
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Field Error Organization');
        $member = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $member->assignOrganization($organization);
        $this->entityManager->flush();
        $this->loginUser($this->client, $owner);

        $crawler = $this->client->request('GET', '/admin/accounts');
        $memberId = $member->getId();
        self::assertNotNull($memberId);
        $csrfToken = $crawler->filter(sprintf('form[action="/admin/accounts/%d/email"] input[name="_csrf_token"]', $memberId))->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', sprintf('/admin/accounts/%d/email', $memberId), [
            '_csrf_token' => $csrfToken,
            'email' => 'invalid-email-address',
            'current_password' => 'a sufficiently long test password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists(sprintf('#account-%d-email[aria-invalid="true"]', $memberId));
        self::assertSame(
            sprintf('account-%d-email-field-error', $memberId),
            $this->client->getCrawler()->filter(sprintf('#account-%d-email', $memberId))->attr('aria-describedby'),
        );
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-email-password', $memberId))->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-email-password', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/email"]', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertSame('invalid-email-address', $this->client->getCrawler()->filter(sprintf('#account-%d-email', $memberId))->attr('value'));

        $this->client->request('POST', sprintf('/admin/accounts/%d/email', $memberId), [
            '_csrf_token' => $csrfToken,
            'email' => 'email-step-up@example.test',
            'current_password' => 'wrong email password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSame('true', $this->client->getCrawler()->filter(sprintf('#account-%d-email-password', $memberId))->attr('aria-invalid'));
        self::assertSame(sprintf('account-%d-email-error', $memberId), $this->client->getCrawler()->filter(sprintf('#account-%d-email-password', $memberId))->attr('aria-describedby'));
        self::assertSame(sprintf('account-%d-email-error', $memberId), $this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/email"]', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));

        $crawler = $this->client->getCrawler();
        $csrfToken = $crawler->filter(sprintf('form[action="/admin/accounts/%d/delete"] input[name="_csrf_token"]', $memberId))->attr('value');
        self::assertIsString($csrfToken);
        $this->client->request('POST', sprintf('/admin/accounts/%d/delete', $memberId), [
            '_csrf_token' => $csrfToken,
            'confirmation' => 'REMOVE',
            'current_password' => 'a sufficiently long test password',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorNotExists(sprintf('#account-%d-delete-error', $memberId));
        self::assertSelectorExists(sprintf('#account-%d-delete-confirmation[aria-invalid="true"]', $memberId));
        self::assertSame(
            sprintf('account-%d-delete-confirmation-error', $memberId),
            $this->client->getCrawler()->filter(sprintf('#account-%d-delete-confirmation', $memberId))->attr('aria-describedby'),
        );
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-delete-password', $memberId))->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-delete-password', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));

        $this->client->request('POST', sprintf('/admin/accounts/%d/delete', $memberId), [
            '_csrf_token' => $csrfToken,
            'confirmation' => 'DELETE',
            'current_password' => 'wrong password must not be echoed',
            '_search' => '',
            '_page' => '1',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertSelectorExists(sprintf('#account-%d-delete-error[role="alert"]', $memberId));
        self::assertSame(
            sprintf('account-%d-delete-error', $memberId),
            $this->client->getCrawler()->filter(sprintf('form[action="/admin/accounts/%d/delete"]', $memberId))->attr('aria-describedby'),
        );
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-delete-confirmation', $memberId))->attr('aria-invalid'));
        self::assertNull($this->client->getCrawler()->filter(sprintf('#account-%d-delete-confirmation', $memberId))->attr('aria-describedby'));
        self::assertSame('true', $this->client->getCrawler()->filter(sprintf('#account-%d-delete-password', $memberId))->attr('aria-invalid'));
        self::assertSame(sprintf('account-%d-delete-error', $memberId), $this->client->getCrawler()->filter(sprintf('#account-%d-delete-password', $memberId))->attr('aria-describedby'));
        self::assertNull($this->client->getResponse()->headers->get('Retry-After'));
        self::assertStringNotContainsString('wrong password must not be echoed', (string) $this->client->getResponse()->getContent());
    }

    public function testPaginationWindowAndNavigationPreserveSearchQuery(): void
    {
        $owner = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $owner, 'Pagination Window Organization');
        $passwordHasher = $this->service(UserPasswordHasherInterface::class);
        for ($index = 0; $index < 61; ++$index) {
            $member = new LocalAccount($this->email('window-member'));
            $member->assignOrganization($organization);
            $member->setWorkflowState(AccountState::Active->value);
            $member->setRoles(['ROLE_USER']);
            $member->setPasswordHash($passwordHasher->hashPassword($member, 'a sufficiently long test password'));
            $member->setDisplayName(sprintf('Window Member %02d', $index));
            $this->entityManager->persist($member);
        }
        $this->entityManager->flush();

        $this->loginUser($this->client, $owner);
        $crawler = $this->client->request('GET', '/admin/accounts?q=window&page=1');

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('#member-result-count', '61 accounts matching “window”');
        self::assertSelectorExists('nav[aria-label="Organization members pages"] [aria-label="Page 1"][aria-current="page"]');
        self::assertSelectorExists('nav[aria-label="Organization members pages"] a[aria-label="Page 5"]');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"] [aria-label="Page 6"]');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"] a[aria-label="Previous page"]');
        self::assertSame(
            '/admin/accounts?q=window&page=2',
            $crawler->filter('nav[aria-label="Organization members pages"] a[aria-label="Next page"]')->attr('href'),
        );

        $crawler = $this->client->request('GET', '/admin/accounts?q=window&page=4');
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('nav[aria-label="Organization members pages"] a[aria-label="Page 2"]');
        self::assertSelectorExists('nav[aria-label="Organization members pages"] a[aria-label="Page 6"]');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"] [aria-label="Page 1"]');
        self::assertSame(
            '/admin/accounts?q=window&page=3',
            $crawler->filter('nav[aria-label="Organization members pages"] a[aria-label="Previous page"]')->attr('href'),
        );
        self::assertSame(
            '/admin/accounts?q=window&page=5',
            $crawler->filter('nav[aria-label="Organization members pages"] a[aria-label="Next page"]')->attr('href'),
        );

        $crawler = $this->client->request('GET', '/admin/accounts?q=window&page=7');
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('nav[aria-label="Organization members pages"] a[aria-label="Page 3"]');
        self::assertSelectorExists('nav[aria-label="Organization members pages"] [aria-label="Page 7"][aria-current="page"]');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"] [aria-label="Page 2"]');
        self::assertSelectorNotExists('nav[aria-label="Organization members pages"] a[aria-label="Next page"]');
        self::assertSame(
            '/admin/accounts?q=window&page=6',
            $crawler->filter('nav[aria-label="Organization members pages"] a[aria-label="Previous page"]')->attr('href'),
        );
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
            self::assertSelectorTextContains('[data-slot="alert"][role="status"]', 'Read-only directory');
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
