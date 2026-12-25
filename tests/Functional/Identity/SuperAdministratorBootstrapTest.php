<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Identity\AccountState;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use DAMA\DoctrineTestBundle\PHPUnit\SkipDatabaseRollback;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class SuperAdministratorBootstrapTest extends WebTestCase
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
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $this->entityManager = $this->service(EntityManagerInterface::class);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testBootstrapAuditsTheGrantAndSuperadminReceivesOnlyTheMemberDirectoryView(): void
    {
        $account = $this->createAccount(AccountState::Active, 'ROLE_ADMIN');
        $organizationOwner = $account->getOrganization()->getOwnerAccount();
        $organizationOwner->markPrimaryEmailVerified(new \DateTimeImmutable());
        $this->entityManager->flush();
        $command = $this->commandTester();

        self::assertSame(Command::SUCCESS, $command->execute(['email' => strtoupper($account->getEmail())]));
        self::assertContains('ROLE_ADMIN', $account->getRoles());
        self::assertContains('ROLE_SUPER_ADMIN', $account->getRoles());
        self::assertCount(1, $this->auditEvents($account));

        $this->loginUser($this->client, $account);
        $this->client->request('GET', '/admin/accounts');

        self::assertResponseIsSuccessful();
        self::assertStringContainsString($account->getOrganization()->getOwnerAccount()->getEmail(), (string) $this->client->getResponse()->getContent());
        self::assertSelectorTextContains('[data-slot="alert"][role="status"]', 'Read-only directory');
        self::assertSelectorNotExists('form[action="/admin/accounts/invite"]');
    }

    public function testRepeatedAndAlreadyBootstrappedAttemptsDoNotGrantAnotherAccount(): void
    {
        $first = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $second = $this->createAccount(AccountState::Active, 'ROLE_USER');
        $command = $this->commandTester();

        self::assertSame(Command::SUCCESS, $command->execute(['email' => $first->getEmail()]));
        self::assertSame(Command::FAILURE, $command->execute(['email' => $first->getEmail()]));
        self::assertSame(Command::FAILURE, $command->execute(['email' => $second->getEmail()]));
        self::assertContains('ROLE_SUPER_ADMIN', $first->getRoles());
        self::assertNotContains('ROLE_SUPER_ADMIN', $second->getRoles());
        self::assertCount(1, $this->auditEvents($first));
        self::assertCount(0, $this->auditEvents($second));
    }

    public function testPreexistingSuperadminMakesBootstrapUnavailable(): void
    {
        $existing = $this->createAccount(AccountState::Active, 'ROLE_SUPER_ADMIN');
        $candidate = $this->createAccount(AccountState::Active, 'ROLE_USER');

        self::assertSame(Command::FAILURE, $this->commandTester()->execute(['email' => $candidate->getEmail()]));
        self::assertNotContains('ROLE_SUPER_ADMIN', $candidate->getRoles());
        self::assertCount(0, $this->auditEvents($candidate));
        self::assertContains('ROLE_SUPER_ADMIN', $existing->getRoles());
    }

    #[DataProvider('inactiveStates')]
    public function testInactiveAccountsCannotReceiveSuperadmin(AccountState $state): void
    {
        $account = $this->createAccount($state, 'ROLE_USER');

        self::assertSame(Command::FAILURE, $this->commandTester()->execute(['email' => $account->getEmail()]));
        self::assertNotContains('ROLE_SUPER_ADMIN', $account->getRoles());
        self::assertCount(0, $this->auditEvents($account));
    }

    /** @return iterable<string, array{AccountState}> */
    public static function inactiveStates(): iterable
    {
        yield 'new' => [AccountState::New];
        yield 'pending verification' => [AccountState::PendingVerification];
        yield 'invited' => [AccountState::Invited];
        yield 'expired' => [AccountState::Expired];
        yield 'disabled' => [AccountState::Disabled];
    }

    #[SkipDatabaseRollback]
    public function testBootstrapMutexSerializesConcurrentDatabaseWriters(): void
    {
        if (!function_exists('proc_open')) {
            self::markTestSkipped('Process creation is unavailable in this test environment.');
        }

        $tableName = 'bootstrap_mutex_test_'.bin2hex(random_bytes(6));
        $startedPath = tempnam(dirname(__DIR__, 3).'/var', 'bootstrap-lock-');
        self::assertNotFalse($startedPath);
        @unlink($startedPath);
        $acquiredPath = $startedPath.'.acquired';
        $connection = $this->entityManager->getConnection();
        $connectionParams = json_encode($connection->getParams(), JSON_THROW_ON_ERROR);
        $process = null;

        try {
            $connection->executeStatement(sprintf('CREATE TABLE %s (id INT NOT NULL PRIMARY KEY CHECK (id = 1))', $tableName));
            $connection->insert($tableName, ['id' => 1]);
            $connection->beginTransaction();
            $connection->executeQuery(sprintf('SELECT id FROM %s WHERE id = 1 FOR UPDATE', $tableName))->fetchOne();

            $script = sprintf(
                'require %s; $connection = \\Doctrine\\DBAL\\DriverManager::getConnection(json_decode(getenv("DBAL_CONNECTION_PARAMS"), true, flags: JSON_THROW_ON_ERROR)); file_put_contents(%s, "ready"); $connection->beginTransaction(); $connection->executeQuery(%s)->fetchOne(); file_put_contents(%s, "acquired"); $connection->commit();',
                var_export(dirname(__DIR__, 3).'/vendor/autoload.php', true),
                var_export($startedPath, true),
                var_export(sprintf('SELECT id FROM %s WHERE id = 1 FOR UPDATE', $tableName), true),
                var_export($acquiredPath, true),
            );
            $pipes = [];
            $environment = getenv();
            $environment['DBAL_CONNECTION_PARAMS'] = $connectionParams;
            $process = proc_open([PHP_BINARY, '-r', $script], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $environment);
            self::assertIsResource($process);
            fclose($pipes[0]);

            $deadline = microtime(true) + 5.0;
            $childStatus = proc_get_status($process);
            while (!is_file($startedPath) && microtime(true) < $deadline) {
                $childStatus = proc_get_status($process);
                if (!$childStatus['running']) {
                    break;
                }
                usleep(10_000);
            }

            if (!is_file($startedPath)) {
                self::fail(sprintf(
                    'Concurrent writer exited with status %d before signaling readiness. stdout: %s stderr: %s',
                    $childStatus['exitcode'],
                    stream_get_contents($pipes[1]),
                    stream_get_contents($pipes[2]),
                ));
            }

            self::assertFileExists($startedPath);
            usleep(100_000);
            self::assertFileDoesNotExist($acquiredPath);

            $connection->commit();
            self::assertSame(0, proc_close($process));
            $process = null;
            self::assertFileExists($acquiredPath);
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
            if (is_resource($process)) {
                proc_terminate($process);
                proc_close($process);
            }
            $connection->executeStatement(sprintf('DROP TABLE IF EXISTS %s', $tableName));
            @unlink($startedPath);
            @unlink($acquiredPath);
        }
    }

    private function createAccount(AccountState $state, string $role): LocalAccount
    {
        $account = new LocalAccount(sprintf('bootstrap-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState($state->value);
        $account->setRoles([$role]);
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
    }

    private function commandTester(): CommandTester
    {
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        return new CommandTester((new Application($kernel))->find('app:account:bootstrap-superadmin'));
    }

    /** @return list<IdentityAuditEvent> */
    private function auditEvents(LocalAccount $account): array
    {
        $events = $this->entityManager->getRepository(IdentityAuditEvent::class)->findBy([
            'account' => $account,
            'eventType' => 'account.super_admin_bootstrapped',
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
