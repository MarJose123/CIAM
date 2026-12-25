<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountAppPasswordService;
use App\Identity\AccountState;
use App\Identity\IdentityAuditLogger;
use App\Repository\AccountAppPasswordRepository;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactoryInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class AccountAppPasswordIssuanceTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const PASSWORD = 'a sufficiently long app password test password';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($key);
        $privateKey = '';
        self::assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        self::setTestEnvironmentVariable('OAUTH_PRIVATE_KEY', $privateKey);
        self::setTestEnvironmentVariable('OAUTH_PUBLIC_KEY', $details['key']);
        self::setTestEnvironmentVariable('OAUTH_PASSPHRASE', '');
        self::setTestEnvironmentVariable('OAUTH_ENCRYPTION_KEY', bin2hex(random_bytes(16)));
    }

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->client = static::createClient();
        $this->client->disableReboot();
        $this->client->setServerParameter('REMOTE_ADDR', sprintf('198.51.100.%d', random_int(10, 240)));

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        PostgreSqlDatabaseCleaner::migrate($kernel);
        $this->entityManager = $this->service(EntityManagerInterface::class);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testCreatedAppPasswordIsShownOnceAfterSeeOtherRedirect(): void
    {
        $account = $this->createAccount();
        $this->loginUser($this->client, $account);

        $this->client->request('GET', '/account/security');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $reauthenticationCrawler = $this->client->followRedirect();
        $reauthenticationToken = $reauthenticationCrawler
            ->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($reauthenticationToken);
        $this->client->request('POST', '/account/reauthenticate', [
            'password' => self::PASSWORD,
            '_csrf_token' => $reauthenticationToken,
        ]);
        self::assertResponseRedirects('/account/security', Response::HTTP_SEE_OTHER);
        $this->client->followRedirect();

        self::assertResponseIsSuccessful();
        $form = $this->client->getCrawler()->filterXPath('//form[.//input[@name="label"]]');
        self::assertCount(1, $form);
        $csrfToken = $form->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/account/security/app-passwords', [
            '_csrf_token' => $csrfToken,
            'label' => 'Browser test app',
            'current_password' => self::PASSWORD,
        ]);

        self::assertResponseRedirects('/account/security', Response::HTTP_SEE_OTHER);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertStringNotContainsString('ciam_ap_', (string) $this->client->getResponse()->headers->get('Location'));
        self::assertStringNotContainsString('ciam_ap_', (string) $this->client->getResponse()->getContent());

        $this->client->followRedirect();

        self::assertResponseIsSuccessful();
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        $issuedPassword = $this->client->getCrawler()->filterXPath('//*[@aria-live="polite"]//code');
        self::assertCount(1, $issuedPassword);
        $secret = $issuedPassword->text();
        self::assertMatchesRegularExpression('/\Aciam_ap_[a-f0-9]{32}\.[A-Za-z0-9_-]{43}\z/', $secret);

        $this->client->request('GET', '/account/security');

        self::assertResponseIsSuccessful();
        self::assertStringNotContainsString($secret, (string) $this->client->getResponse()->getContent());
        self::assertCount(0, $this->client->getCrawler()->filterXPath('//*[@aria-live="polite"]//code'));
    }

    public function testRevokedAppPasswordDoesNotCountTowardIssuanceLimit(): void
    {
        $account = $this->createAccount();
        $service = $this->service(AccountAppPasswordService::class);
        $issued = [];
        for ($number = 1; $number <= 10; ++$number) {
            $issued[] = $service->issue($account, 'Test application '.$number);
        }

        $revokedId = $issued[0]->password->getId();
        self::assertNotNull($revokedId);
        self::assertTrue($service->revoke($account, $revokedId));

        $service->issue($account, 'Replacement application');
        self::assertCount(11, $service->listFor($account));
    }

    public function testIssuanceChecksActivePasswordLimitWhileHoldingAccountWriteLock(): void
    {
        $account = $this->createAccount();
        $service = $this->service(AccountAppPasswordService::class);
        for ($number = 1; $number <= 10; ++$number) {
            $service->issue($account, 'Locked test application '.$number);
        }

        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())
            ->method('wrapInTransaction')
            ->willReturnCallback(static fn (callable $operation): mixed => $operation());
        $entityManager->expects(self::once())
            ->method('refresh')
            ->with($account, LockMode::PESSIMISTIC_WRITE);

        $lockedService = new AccountAppPasswordService(
            $this->service(AccountAppPasswordRepository::class),
            $entityManager,
            $this->service(PasswordHasherFactoryInterface::class),
            $this->service(ClockInterface::class),
            $this->service(IdentityAuditLogger::class),
        );

        try {
            $lockedService->issue($account, 'Eleventh application');
            self::fail('Issuance must reject an account that already has ten active app passwords.');
        } catch (\InvalidArgumentException) {
            self::assertSame(10, $this->service(AccountAppPasswordRepository::class)->countActiveForAccount($account));
        }
    }

    private function createAccount(): LocalAccount
    {
        $account = new LocalAccount(sprintf('app-password-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($account, self::PASSWORD));
        $this->entityManager->persist($account);
        $this->entityManager->flush();

        return $account;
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

    private static function setTestEnvironmentVariable(string $name, string $value): void
    {
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv($name.'='.$value);
    }
}
