<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountState;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class TestClockFixtureTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const STATE_FILE_ENV = 'BROWSER_TEST_CLOCK_STATE_FILE';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private string $stateFile;
    private string|false $previousProcessStateFile;
    private string|false $previousServerStateFile;
    private string|false $previousEnvironmentStateFile;

    protected function setUp(): void
    {
        parent::setUp();
        $this->previousProcessStateFile = getenv(self::STATE_FILE_ENV);
        $this->previousServerStateFile = is_string($_SERVER[self::STATE_FILE_ENV] ?? null)
            ? $_SERVER[self::STATE_FILE_ENV]
            : false;
        $this->previousEnvironmentStateFile = is_string($_ENV[self::STATE_FILE_ENV] ?? null)
            ? $_ENV[self::STATE_FILE_ENV]
            : false;
        $this->stateFile = sys_get_temp_dir().DIRECTORY_SEPARATOR.'test-clock-fixture-'.bin2hex(random_bytes(16));
        putenv(self::STATE_FILE_ENV.'='.$this->stateFile);
        $_SERVER[self::STATE_FILE_ENV] = $this->stateFile;
        $_ENV[self::STATE_FILE_ENV] = $this->stateFile;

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
        $account = new LocalAccount('clock-fixture-'.bin2hex(random_bytes(6)).'@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setRoles(['ROLE_ADMIN']);
        $passwordHasher = static::getContainer()->get(UserPasswordHasherInterface::class);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $passwordHasher);
        $account->setPasswordHash($passwordHasher->hashPassword($account, 'clock-fixture-password'));
        $this->entityManager->persist($account);
        $this->entityManager->flush();
        $this->loginUser($this->client, $account);
    }

    protected function tearDown(): void
    {
        try {
            $this->entityManager->close();
            parent::tearDown();
        } finally {
            if (is_file($this->stateFile)) {
                unlink($this->stateFile);
            }

            $this->restoreProcessEnvironment($this->previousProcessStateFile);
            $this->restoreEnvironmentValue($_SERVER, $this->previousServerStateFile);
            $this->restoreEnvironmentValue($_ENV, $this->previousEnvironmentStateFile);
        }
    }

    public function testClockActionsPersistAcrossSeparateRequestsAndAffectStatus(): void
    {
        $this->client->request('GET', '/_test/clock');
        self::assertResponseIsSuccessful();
        $clockResponse = $this->responseJson();
        self::assertSame(['csrf_token', 'timestamp'], array_keys($clockResponse));
        $cacheControl = strtolower((string) $this->client->getResponse()->headers->get('Cache-Control'));
        $cacheControlDirectives = array_map('trim', explode(',', $cacheControl));
        self::assertContains('private', $cacheControlDirectives);
        self::assertContains('no-store', $cacheControlDirectives);
        $csrfToken = $clockResponse['csrf_token'] ?? null;
        self::assertIsString($csrfToken);
        $timestamp = $clockResponse['timestamp'] ?? null;
        self::assertIsString($timestamp);
        $parsedTimestamp = \DateTimeImmutable::createFromFormat(DATE_ATOM, $timestamp);
        self::assertInstanceOf(\DateTimeImmutable::class, $parsedTimestamp);
        self::assertSame($timestamp, $parsedTimestamp->format(DATE_ATOM));

        $this->postClockAction('freeze', $csrfToken);
        self::assertResponseIsSuccessful();
        $cacheControl = strtolower((string) $this->client->getResponse()->headers->get('Cache-Control'));
        $cacheControlDirectives = array_map('trim', explode(',', $cacheControl));
        self::assertContains('private', $cacheControlDirectives);
        self::assertContains('no-store', $cacheControlDirectives);
        $frozenTimestamp = $this->timestampFromResponse();

        $this->postClockAction('advance', $csrfToken, 600);
        self::assertResponseIsSuccessful();
        self::assertSame($frozenTimestamp + 600, $this->timestampFromResponse());

        $this->client->request('GET', '/account/reauthenticate/status');
        self::assertResponseIsSuccessful();
        self::assertTrue($this->responseJson()['reauthentication_required'] ?? false);

        $this->postClockAction('resume', $csrfToken);
        self::assertResponseIsSuccessful();
        self::assertGreaterThanOrEqual(time() - 1, $this->timestampFromResponse());
        self::assertLessThanOrEqual(time() + 1, $this->timestampFromResponse());

        $this->postClockAction('advance', $csrfToken, 1);
        self::assertResponseStatusCodeSame(409);
    }

    private function postClockAction(string $action, string $csrfToken, ?int $seconds = null): void
    {
        $parameters = ['action' => $action, '_csrf_token' => $csrfToken];
        if ($seconds !== null) {
            $parameters['seconds'] = $seconds;
        }

        $origin = $this->client->getRequest()->getSchemeAndHttpHost();
        $this->client->request('POST', '/_test/clock', $parameters, [], [
            'HTTP_ORIGIN' => $origin,
            'HTTP_SEC_FETCH_SITE' => 'same-origin',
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

    private function timestampFromResponse(): int
    {
        $timestamp = $this->responseJson()['timestamp'] ?? null;
        self::assertIsString($timestamp);

        return (new \DateTimeImmutable($timestamp))->getTimestamp();
    }

    private function restoreProcessEnvironment(string|false $value): void
    {
        if ($value === false) {
            putenv(self::STATE_FILE_ENV);

            return;
        }

        putenv(self::STATE_FILE_ENV.'='.$value);
    }

    /** @param array<string, mixed> $environment */
    private function restoreEnvironmentValue(array &$environment, string|false $value): void
    {
        if ($value === false) {
            unset($environment[self::STATE_FILE_ENV]);

            return;
        }

        $environment[self::STATE_FILE_ENV] = $value;
    }
}
