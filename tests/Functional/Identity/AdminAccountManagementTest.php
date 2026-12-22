<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountState;
use App\Identity\IdentityAuditLogger;
use App\Identity\IdentityMailer;
use App\Identity\IdentityTokenManager;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\PasswordPolicy;
use App\Repository\LocalAccountRepository;
use App\Repository\SocialIdentityRepository;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Driver\AbstractException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Workflow\Registry;

final class AdminAccountManagementTest extends WebTestCase
{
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

    public function testAdminInterfaceRequiresAuthenticationAndAdministratorRole(): void
    {
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseRedirects('/signin');

        $user = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $this->client->loginUser($user);
        $this->client->request('GET', '/admin/accounts');

        self::assertResponseStatusCodeSame(403);
    }

    public function testAdministratorCanInviteProvisionUpdateActivateAndDisableAccounts(): void
    {
        $admin = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $this->client->loginUser($admin);

        $crawler = $this->client->request('GET', '/admin/accounts');
        self::assertSelectorExists('[data-slot="card"][role="region"][aria-labelledby="page-title"]');
        self::assertSelectorExists('[data-slot="card"][data-size="sm"][aria-labelledby="invite-title"]');
        self::assertSelectorTextContains('[aria-labelledby="invite-title"]', 'Send an invitation so a new account can be activated.');
        $accountTable = $crawler->filter('div[role="region"][aria-labelledby="accounts-title"]');
        self::assertCount(1, $accountTable);
        self::assertSame('0', $accountTable->attr('tabindex'));
        self::assertStringContainsString('focus-visible:outline-2', (string) $accountTable->attr('class'));
        self::assertGreaterThan(0, $crawler->filter('th[scope="row"][id^="account-"]')->count());
        self::assertSelectorExists('button[aria-label^="Update email for "]');
        self::assertSelectorExists('button[aria-label^="Disable account "]');
        $forms = $crawler->filter('form');
        self::assertSame($forms->count(), $crawler->filter('form[aria-labelledby]')->count());
        foreach ($forms as $formElement) {
            self::assertInstanceOf(\DOMElement::class, $formElement);
            $labelledBy = trim($formElement->getAttribute('aria-labelledby'));
            self::assertNotSame('', $labelledBy);
            foreach (preg_split('/\s+/', $labelledBy) ?: [] as $labelId) {
                self::assertCount(1, $crawler->filter(sprintf('[id="%s"]', $labelId)));
            }
        }
        self::assertSelectorTextContains('#provision_password_help', 'Use a strong password with at least 12 characters.');
        self::assertStringContainsString(
            'provision_password_help',
            (string) $crawler->filter('#provision_password')->attr('aria-describedby'),
        );
        self::assertSame('new-password', $crawler->filter('#provision_password')->attr('autocomplete'));
        $passwordHash = $admin->getPassword();
        self::assertNotNull($passwordHash);
        self::assertStringNotContainsString($passwordHash, $crawler->html());
        self::assertStringNotContainsString('password_hash', $crawler->html());
        self::assertStringNotContainsString('ROLE_ADMIN', $crawler->html());

        $invitedEmail = $this->email('invited');
        $form = $crawler->selectButton('Send invitation')->form(['invite[email]' => $invitedEmail]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame(AccountState::Invited, $this->accounts->findByEmail($invitedEmail)?->getState());
        $this->client->followRedirect();
        self::assertSelectorExists('[data-flash="status"][role="status"]');
        self::assertSelectorTextSame('[data-flash="status"] [data-slot="alert-title"]', 'Status update');
        self::assertSelectorTextSame('[data-flash="status"] [data-slot="alert-description"]', 'Invitation sent.');

        $provisionedEmail = $this->email('provisioned');
        $plainPassword = 'a sufficiently long provision password';
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Provision account')->form([
            'provision[email]' => $provisionedEmail,
            'provision[password]' => $plainPassword,
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');

        $provisioned = $this->accounts->findByEmail($provisionedEmail);
        self::assertNotNull($provisioned);
        self::assertSame(AccountState::Active, $provisioned->getState());
        self::assertNotSame($plainPassword, $provisioned->getPassword());
        self::assertNotContains('ROLE_ADMIN', $provisioned->getRoles());

        $newEmail = $this->email('updated');
        $accountId = $provisioned->getId();
        self::assertNotNull($accountId);
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->filter(sprintf('form[action="/admin/accounts/%d/email"]', $accountId))
            ->form(['email_'.$accountId.'[email]' => $newEmail]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame($newEmail, $this->accounts->find($accountId)?->getEmail());

        $disabled = $this->createAccount(AccountState::Disabled, 'ROLE_USER');
        $disabledId = $disabled->getId();
        self::assertNotNull($disabledId);
        $crawler = $this->client->request('GET', '/admin/accounts');
        self::assertSelectorExists('button[aria-label^="Activate account "]');
        $form = $crawler->filter(sprintf('form[action="/admin/accounts/%d/activate"]', $disabledId))->form();
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame(AccountState::Active, $this->accounts->find($disabledId)?->getState());

        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->filter(sprintf('form[action="/admin/accounts/%d/disable"]', $accountId))->form();
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame(AccountState::Disabled, $this->accounts->find($accountId)?->getState());
    }

    public function testConcurrentEmailConflictsRedirectSafelyForAdminMutations(): void
    {
        $admin = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $account = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->client->loginUser($admin);

        $exception = $this->emailConstraintViolation();
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())
            ->method('wrapInTransaction')
            ->willThrowException($exception);
        $entityManager->expects(self::once())->method('persist');
        $entityManager->expects(self::exactly(2))
            ->method('flush')
            ->willThrowException($exception);
        static::getContainer()->set(
            AccountLifecycleService::class,
            $this->lifecycleWithEntityManager($entityManager),
        );

        $inviteEmail = $this->email('race-invite');
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Send invitation')->form(['invite[email]' => $inviteEmail]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertNull($this->accounts->findByEmail($inviteEmail));

        $provisionEmail = $this->email('race-provision');
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Provision account')->form([
            'provision[email]' => $provisionEmail,
            'provision[password]' => 'a sufficiently long provision password',
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertNull($this->accounts->findByEmail($provisionEmail));

        $updatedEmail = $this->email('race-update');
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->filter(sprintf('form[action="/admin/accounts/%d/email"]', $accountId))
            ->form(['email_'.$accountId.'[email]' => $updatedEmail]);
        $this->client->submit($form);
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame($account->getEmail(), $this->accounts->find($accountId)?->getEmail());
        self::assertNull($this->accounts->findByEmail($updatedEmail));
    }

    public function testAdminMutationsRejectMissingCsrfAndInvalidWorkflowTransitions(): void
    {
        $admin = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $this->client->loginUser($admin);

        $this->client->request('GET', '/admin/accounts/invite');
        self::assertResponseStatusCodeSame(405);

        $invalidEmail = 'not-an-email';
        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Provision account')->form([
            'provision[email]' => $invalidEmail,
            'provision[password]' => 'short',
        ]);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('#provision_email_errors', 'Enter a valid email address.');
        self::assertSelectorTextContains(
            '#provision_password_errors',
            'Use a strong password with at least 12 characters.',
        );
        self::assertSame('true', $crawler->filter('#provision_email')->attr('aria-invalid'));
        self::assertSame('true', $crawler->filter('#provision_password')->attr('aria-invalid'));
        self::assertStringContainsString(
            'provision_email_errors',
            (string) $crawler->filter('#provision_email')->attr('aria-describedby'),
        );
        self::assertStringContainsString(
            'provision_password_errors',
            (string) $crawler->filter('#provision_password')->attr('aria-describedby'),
        );
        self::assertSame(1, $crawler->filter('#provision_email_errors #provision_email_error1')->count());
        self::assertSame(1, $crawler->filter('#provision_password_errors #provision_password_error1')->count());
        self::assertNull($this->accounts->findByEmail($invalidEmail));

        $inviteEmail = $this->email('csrf');
        $this->client->request('POST', '/admin/accounts/invite', ['invite' => ['email' => $inviteEmail]]);
        self::assertResponseStatusCodeSame(422);
        self::assertNull($this->accounts->findByEmail($inviteEmail));

        $disabledAccount = $this->createAccount(AccountState::Disabled, 'ROLE_USER');
        $disabledId = $disabledAccount->getId();
        self::assertNotNull($disabledId);
        $crawler = $this->client->request('GET', '/admin/accounts');
        self::assertSelectorExists('button[aria-label^="Activate account "]');
        $activationForm = $crawler->filter(sprintf('form[action="/admin/accounts/%d/activate"]', $disabledId));
        $csrfToken = $activationForm->filter('input[type="hidden"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->client->submit($activationForm->form());
        self::assertResponseRedirects('/admin/accounts');
        self::assertSame(AccountState::Active, $this->accounts->find($disabledId)?->getState());

        $this->client->request('POST', sprintf('/admin/accounts/%d/activate', $disabledId), [
            'activate_'.$disabledId => ['_token' => $csrfToken, 'submit' => 'Activate account'],
        ]);
        self::assertResponseStatusCodeSame(409);
        self::assertSame(AccountState::Active, $this->accounts->find($disabledId)?->getState());
    }

    public function testAdminAccountFormsShowFieldSpecificValidationMessages(): void
    {
        $admin = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $account = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->client->loginUser($admin);

        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Send invitation')->form(['invite[email]' => '']);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('#invite_email_errors', 'Enter an email address.');

        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Send invitation')->form([
            'invite[email]' => str_repeat('a', 255),
        ]);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains(
            '#invite_email_errors',
            'Email address must be 254 characters or fewer.',
        );

        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->selectButton('Provision account')->form([
            'provision[email]' => $this->email('validation'),
            'provision[password]' => '',
        ]);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('#provision_password_errors', 'Enter a password.');

        $crawler = $this->client->request('GET', '/admin/accounts');
        $form = $crawler->filter(sprintf('form[action="/admin/accounts/%d/email"]', $accountId))
            ->form(['email_'.$accountId.'[email]' => 'not-an-email']);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains(
            '#email_'.$accountId.'_email_errors',
            'Enter a valid email address.',
        );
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

        /** @var list<IdentityAuditEvent> $events */
        return $events;
    }

    private function lifecycleWithEntityManager(EntityManagerInterface $entityManager): AccountLifecycleService
    {
        $authorizationChecker = $this->createMock(AuthorizationCheckerInterface::class);
        $authorizationChecker->expects(self::exactly(3))
            ->method('isGranted')
            ->with('ROLE_ADMIN')
            ->willReturn(true);

        return new AccountLifecycleService(
            entityManager: $entityManager,
            accounts: $this->accounts,
            socialIdentities: $this->service(SocialIdentityRepository::class),
            workflows: $this->service(Registry::class),
            authorizationChecker: $authorizationChecker,
            passwordHasher: $this->service(UserPasswordHasherInterface::class),
            passwordPolicy: $this->service(PasswordPolicy::class),
            tokens: $this->service(IdentityTokenManager::class),
            mailer: $this->service(IdentityMailer::class),
            audit: $this->service(IdentityAuditLogger::class),
            clock: $this->service(ClockInterface::class),
            legalPolicies: $this->service(LegalPolicyConfiguration::class),
        );
    }

    private function emailConstraintViolation(): UniqueConstraintViolationException
    {
        $driverException = new class('UNIQUE constraint failed: local_accounts.email') extends AbstractException {
        };

        return new UniqueConstraintViolationException($driverException, null);
    }

    /**
     * @template T of object
     * @param class-string<T> $class
     * @return T
     */
    private function service(string $class): object
    {
        $service = static::getContainer()->get($class);
        self::assertInstanceOf($class, $service);

        return $service;
    }
}