<?php

declare(strict_types=1);

namespace App\Tests\Functional\Oidc;

use App\Controller\OidcTokenIntrospectionController;
use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Entity\ResourceApplication;
use App\Entity\ResourceServerCredential;
use App\Identity\AccountState;
use App\Identity\ResourceApplicationSyncService;
use App\Identity\ResourceServerCredentialRotationService;
use App\Oidc\CiamScopeRegistry;
use App\Oidc\IntrospectionConcurrencyGateInterface;
use App\Oidc\OidcAccessTokenStateValidator;
use App\Oidc\OidcAccessTokenVerifier;
use App\Oidc\OidcRedisConnectionFactory;
use App\Oidc\RedisIntrospectionConcurrencyGate;
use App\Repository\LocalAccountRepository;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Repository\ResourceApplicationRepository;
use App\Repository\ResourceServerCredentialLookupInterface;
use App\Repository\ResourceServerCredentialRepository;
use App\Tests\Support\Clock\TestAwareClock;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Driver\PDO\Exception as PdoDriverException;
use Doctrine\DBAL\Exception\ConnectionException;
use Doctrine\DBAL\Exception\ServerException;
use Doctrine\ORM\EntityManagerInterface;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class OidcTokenIntrospectionControllerTest extends WebTestCase
{
    private const SERVICE_CLIENT_ID = 'oidc-introspection-service-client';
    private const SERVICE_CLIENT_SECRET = 'test-only-introspection-client-secret';
    private const USER_CLIENT_ID = 'oidc-introspection-user-client';
    private const USER_CLIENT_SECRET = 'an introspection test password';
    private const REVOCATION_CLIENT_ID = 'oidc-revocation-confidential-client';
    private const REVOCATION_CLIENT_SECRET = 'test-only-revocation-client-secret';
    private const API_AUDIENCE = 'https://api.app-a.example';
    private const SECOND_API_AUDIENCE = 'https://api.app-b.example';
    private const ACCOUNT_EMAIL = 'oidc-introspection-user@example.test';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private LocalAccount $account;
    private string $appACredentialIdentifier;
    private string $appACredentialSecret;

    /** @var non-empty-string */
    private static string $privateKey;

    /** @var non-empty-string */
    private static string $publicKey;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($key);
        self::assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);
        if ($privateKey === '' || $details['key'] === '') {
            self::fail('OpenSSL returned an empty signing key.');
        }

        self::$privateKey = $privateKey;
        self::$publicKey = $details['key'];
        self::setTestEnvironmentVariable('OAUTH_PRIVATE_KEY', $privateKey);
        self::setTestEnvironmentVariable('OAUTH_PUBLIC_KEY', $details['key']);
        self::setTestEnvironmentVariable('OAUTH_PASSPHRASE', '');
        self::setTestEnvironmentVariable('OAUTH_ENCRYPTION_KEY', bin2hex(random_bytes(16)));
        self::setTestEnvironmentVariable('OIDC_PREVIOUS_PUBLIC_KEYS', '[]');
        self::setTestEnvironmentVariable('OIDC_CORS_ORIGINS', '[]');
    }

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

        $container = static::getContainer();
        $testClock = $container->get(ClockInterface::class);
        self::assertInstanceOf(TestAwareClock::class, $testClock);
        $testClock->resume();
        $entityManager = $container->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;

        $this->account = new LocalAccount(self::ACCOUNT_EMAIL);
        OrganizationAccountFixture::assignToDefault($this->entityManager, $this->account);
        $this->account->setRegistrationNames('Ada', 'Lovelace');
        $this->account->setWorkflowState(AccountState::Active->value);
        $accountHasher = $container->get(UserPasswordHasherInterface::class);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $accountHasher);
        $this->account->setPasswordHash($accountHasher->hashPassword($this->account, self::USER_CLIENT_SECRET));

        $clientHasher = $container->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $clientHasher);
        $serviceClient = new RegisteredOidcClient(
            name: 'OIDC introspection service client',
            identifier: self::SERVICE_CLIENT_ID,
            secret: $clientHasher->hash(self::SERVICE_CLIENT_SECRET),
        );
        $serviceClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $serviceClient->setGrants(new Grant('client_credentials'));
        $serviceClient->setScopes(new Scope('appA.users.READ'), new Scope('appB.orders.READ'));
        $serviceClient->setActive(true);

        $userClient = new RegisteredOidcClient(
            name: 'OIDC introspection user client',
            identifier: self::USER_CLIENT_ID,
            secret: null,
        );
        $userClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $userClient->setRedirectUris(new RedirectUri('https://introspection.example.test/callback'));
        $userClient->setGrants(new Grant('authorization_code'), new Grant('refresh_token'));
        $userClient->setScopes(new Scope('openid'), new Scope('appA.users.READ'));
        $userClient->setActive(true);

        $revocationClient = new RegisteredOidcClient(
            name: 'OIDC revocation confidential client',
            identifier: self::REVOCATION_CLIENT_ID,
            secret: $clientHasher->hash(self::REVOCATION_CLIENT_SECRET),
        );
        $revocationClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $revocationClient->setRedirectUris(new RedirectUri('https://introspection.example.test/callback'));
        $revocationClient->setGrants(new Grant('authorization_code'));
        $revocationClient->setScopes(new Scope('openid'));
        $revocationClient->setActive(true);

        $this->entityManager->persist($this->account);
        $this->entityManager->persist($serviceClient);
        $this->entityManager->persist($userClient);
        $this->entityManager->persist($revocationClient);
        $this->entityManager->flush();

        $resourceSync = $container->get(ResourceApplicationSyncService::class);
        self::assertInstanceOf(ResourceApplicationSyncService::class, $resourceSync);
        $resourceSync->synchronize();

        $clock = $container->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $applicationRepository = $container->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $applicationRepository);
        $applicationA = $applicationRepository->find('app_a');
        $applicationB = $applicationRepository->find('app_b');
        self::assertInstanceOf(ResourceApplication::class, $applicationA);
        self::assertInstanceOf(ResourceApplication::class, $applicationB);
        $applicationA->setEnabled(true, $clock->now());
        $applicationB->setEnabled(true, $clock->now());
        $this->entityManager->flush();

        $rotationService = $container->get(ResourceServerCredentialRotationService::class);
        self::assertInstanceOf(ResourceServerCredentialRotationService::class, $rotationService);
        $credentialA = $rotationService->rotate($applicationA);
        $this->appACredentialIdentifier = $credentialA['credential']->getIdentifier();
        $this->appACredentialSecret = $credentialA['secret'];
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testValidBasicCredentialReceivesAnActiveResourceFilteredResponse(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ appB.orders.READ');
        if ($token === '') {
            self::fail('The provider returned an empty access token.');
        }
        $testConfiguration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText(self::$privateKey),
            InMemory::plainText(self::$publicKey),
        );
        $parsedToken = $testConfiguration->parser()->parse($token);
        self::assertInstanceOf(UnencryptedToken::class, $parsedToken);
        self::assertSame('at+jwt', $parsedToken->headers()->get('typ'));
        self::assertSame(sha1(self::$publicKey), $parsedToken->headers()->get('kid'));
        self::assertSame($this->canonicalIssuer(), $parsedToken->claims()->get('iss'));
        $issuedAt = $parsedToken->claims()->get('iat');
        $notBefore = $parsedToken->claims()->get('nbf');
        $expiresAt = $parsedToken->claims()->get('exp');
        self::assertInstanceOf(\DateTimeImmutable::class, $issuedAt);
        self::assertInstanceOf(\DateTimeImmutable::class, $notBefore);
        self::assertInstanceOf(\DateTimeImmutable::class, $expiresAt);
        self::assertSame($issuedAt->getTimestamp(), $notBefore->getTimestamp());
        self::assertLessThanOrEqual(300, $expiresAt->getTimestamp() - $issuedAt->getTimestamp());
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $validator = $testConfiguration->validator();
        self::assertTrue($validator->validate(
            $parsedToken,
            new SignedWith(new Sha256(), InMemory::plainText(self::$publicKey)),
        ), 'Access-token signature did not verify with the configured test public key.');
        self::assertTrue($validator->validate($parsedToken, new IssuedBy($this->canonicalIssuer())));
        $strictlyValidAt = $validator->validate($parsedToken, new StrictValidAt($clock));
        $verifier = static::getContainer()->get(OidcAccessTokenVerifier::class);
        self::assertInstanceOf(OidcAccessTokenVerifier::class, $verifier);
        $jwt = $verifier->verify($token);
        $tokenTimeDetails = ['now' => $clock->now()->format('Y-m-d H:i:s.uP')];
        foreach (['iat', 'nbf', 'exp'] as $claimName) {
            $claim = $parsedToken->claims()->get($claimName);
            $tokenTimeDetails[$claimName] = $claim instanceof \DateTimeImmutable
                ? $claim->format('Y-m-d H:i:s.uP')
                : get_debug_type($claim);
        }
        self::assertNotNull($jwt, json_encode(['timing' => $tokenTimeDetails], JSON_THROW_ON_ERROR));
        $stateValidator = static::getContainer()->get(OidcAccessTokenStateValidator::class);
        self::assertInstanceOf(OidcAccessTokenStateValidator::class, $stateValidator);
        $activeToken = $stateValidator->validate($jwt);
        $manager = static::getContainer()->get(AccessTokenManagerInterface::class);
        self::assertInstanceOf(AccessTokenManagerInterface::class, $manager);
        $claims = $jwt->claims()->all();
        $tokenIdentifier = $claims['jti'] ?? null;
        self::assertIsString($tokenIdentifier);
        $storedToken = $manager->find($tokenIdentifier);
        $registeredClients = static::getContainer()->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $registeredClients);
        $registeredClient = $registeredClients->findByClientId(self::SERVICE_CLIENT_ID);
        self::assertInstanceOf(RegisteredOidcClient::class, $registeredClient);
        $scopeRegistry = static::getContainer()->get(CiamScopeRegistry::class);
        self::assertInstanceOf(CiamScopeRegistry::class, $scopeRegistry);
        $scopeClaim = $claims['scope'] ?? null;
        self::assertIsString($scopeClaim);
        $scopeIdentifiers = explode(' ', $scopeClaim);
        $expectedAudiences = $scopeRegistry->audiencesForScopes($scopeIdentifiers);
        if (is_array($expectedAudiences)) {
            sort($expectedAudiences, SORT_STRING);
        }
        $rawAudiences = $claims['aud'] ?? null;
        $actualAudiences = [];
        if (is_string($rawAudiences)) {
            $actualAudiences = [$rawAudiences];
        } else {
            self::assertIsArray($rawAudiences);
            foreach ($rawAudiences as $audience) {
                self::assertIsString($audience);
                $actualAudiences[] = $audience;
            }
        }
        sort($actualAudiences, SORT_STRING);
        $resourceApplications = static::getContainer()->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $resourceApplications);
        $resourceStates = [];
        foreach ($scopeRegistry->resourceKeysForScopes($scopeIdentifiers) ?? [] as $resourceKey) {
            $application = $resourceApplications->find($resourceKey);
            $resourceStates[$resourceKey] = $application instanceof ResourceApplication
                ? ['active' => $application->isEnabled(), 'catalog_version' => $application->getCatalogVersion()]
                : null;
        }
        $tokenTiming = ['now' => $clock->now()->getTimestamp()];
        foreach (['iat', 'nbf', 'exp'] as $claimName) {
            $tokenTiming[$claimName] = $claims[$claimName] instanceof \DateTimeImmutable
                ? $claims[$claimName]->getTimestamp()
                : ($claims[$claimName] ?? null);
        }
        $tokenTiming['strictly_valid_at'] = $strictlyValidAt;
        self::assertNotNull($activeToken, json_encode([
            'stored_token' => $storedToken === null ? null : [
                'token' => $storedToken->getIdentifier(),
                'client' => $storedToken->getClient()->getIdentifier(),
                'scopes' => array_map(strval(...), $storedToken->getScopes()),
                'expiry' => $storedToken->getExpiry()->getTimestamp(),
                'revoked' => $storedToken->isRevoked(),
            ],
            'registered_client' => [
                'active' => $registeredClient->isActive(),
                'scopes' => array_map(strval(...), $registeredClient->getScopes()),
                'grants' => array_map(strval(...), $registeredClient->getGrants()),
            ],
            'resources' => $resourceStates,
            'audiences' => ['expected' => $expectedAudiences, 'actual' => $actualAudiences],
            'timing' => $tokenTiming,
        ], JSON_THROW_ON_ERROR));
        self::assertTrue($strictlyValidAt, json_encode(['timing' => $tokenTiming], JSON_THROW_ON_ERROR));
        $this->requestIntrospection($token, $this->appABasicCredentials());

        self::assertResponseStatusCodeSame(200);
        $response = $this->jsonResponse();
        self::assertSame(true, $response['active'] ?? null);
        self::assertSame($this->canonicalIssuer(), $response['iss'] ?? null);
        self::assertSame([self::API_AUDIENCE, self::SECOND_API_AUDIENCE], $response['aud'] ?? null);
        self::assertSame(self::SERVICE_CLIENT_ID, $response['client_id'] ?? null);
        self::assertSame('appA.users.READ', $response['scope'] ?? null);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSame('no-cache', $this->client->getResponse()->headers->get('Pragma'));
        self::assertNull($this->client->getResponse()->headers->get('Set-Cookie'));
    }

    public function testValidTokenForAnotherApiRemainsActiveWithItsFullAudienceAndNoScope(): void
    {
        $token = $this->issueClientCredentialsToken('appB.orders.READ');
        $this->requestIntrospection($token, $this->appABasicCredentials());

        self::assertResponseStatusCodeSame(200);
        $response = $this->jsonResponse();
        self::assertSame(true, $response['active'] ?? null);
        self::assertSame(self::SECOND_API_AUDIENCE, $response['aud'] ?? null);
        self::assertSame('', $response['scope'] ?? null);
    }

    public function testSingleStringAudienceRemainsActiveDuringIntrospection(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');
        $stringAudienceToken = $this->replaceTokenClaim($token, 'aud', self::API_AUDIENCE);
        $this->requestIntrospection($stringAudienceToken, $this->appABasicCredentials());

        self::assertResponseStatusCodeSame(200);
        $response = $this->jsonResponse();
        self::assertSame(true, $response['active'] ?? null);
        self::assertSame(self::API_AUDIENCE, $response['aud'] ?? null);
        self::assertSame('appA.users.READ', $response['scope'] ?? null);
    }

    public function testUnknownExpiredAndRevokedTokensReturnExactlyInactive(): void
    {
        $this->assertInactiveToken('unknown-token');

        $validToken = $this->issueClientCredentialsToken('appA.users.READ');
        $this->assertInactiveToken($this->replaceTokenClaim($validToken, 'exp', time() - 1));

        $this->client->request('POST', '/revoke', [
            'token' => $validToken,
            'token_type_hint' => 'access_token',
        ], [], [
            'HTTP_AUTHORIZATION' => $this->basicCredentials(self::SERVICE_CLIENT_ID, self::SERVICE_CLIENT_SECRET),
        ]);
        self::assertResponseStatusCodeSame(200);
        $this->assertInactiveToken($validToken);
    }

    public function testRevocationRejectsMissingClientCredentials(): void
    {
        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame(['error' => 'invalid_client'], $this->jsonResponse());
        self::assertSame('Basic realm="oauth2"', $this->client->getResponse()->headers->get('WWW-Authenticate'));
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSame('no-cache', $this->client->getResponse()->headers->get('Pragma'));
    }

    public function testRevocationRejectsAnIncorrectClientSecret(): void
    {
        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'HTTP_AUTHORIZATION' => $this->basicCredentials(self::REVOCATION_CLIENT_ID, 'wrong-test-only-secret'),
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame(['error' => 'invalid_client'], $this->jsonResponse());
        self::assertSame('Basic realm="oauth2"', $this->client->getResponse()->headers->get('WWW-Authenticate'));
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSame('no-cache', $this->client->getResponse()->headers->get('Pragma'));
    }

    public function testConfidentialClientCanRevokeOnlyItsIdentityOnlyAccessToken(): void
    {
        $token = $this->issueUserAccessToken('openid', self::REVOCATION_CLIENT_ID, self::REVOCATION_CLIENT_SECRET);
        $claims = $this->jwtClaims($token);
        $tokenId = $claims['jti'] ?? null;
        self::assertIsString($tokenId);
        self::assertSame('openid', $claims['scope'] ?? null);
        self::assertSame($this->canonicalIssuer().'/userinfo', $claims['aud'] ?? null);

        $this->requestIntrospection($token, $this->appABasicCredentials());
        self::assertResponseStatusCodeSame(200);
        self::assertSame(true, $this->jsonResponse()['active'] ?? null);

        $revocationRequest = ['token' => $token, 'token_type_hint' => 'access_token'];
        $this->client->request('POST', '/revoke', $revocationRequest, [], [
            'HTTP_AUTHORIZATION' => $this->basicCredentials(self::SERVICE_CLIENT_ID, self::SERVICE_CLIENT_SECRET),
        ]);
        self::assertResponseStatusCodeSame(200);

        $revoked = $this->entityManager->getConnection()->fetchOne(
            'SELECT CASE WHEN revoked THEN 1 ELSE 0 END FROM oauth2_access_token WHERE identifier = :identifier',
            ['identifier' => $tokenId],
        );
        self::assertSame(0, filter_var($revoked, FILTER_VALIDATE_INT));
        $this->requestIntrospection($token, $this->appABasicCredentials());
        self::assertResponseStatusCodeSame(200);
        self::assertSame(true, $this->jsonResponse()['active'] ?? null);

        $this->client->request('POST', '/revoke', $revocationRequest, [], [
            'HTTP_AUTHORIZATION' => $this->basicCredentials(self::REVOCATION_CLIENT_ID, self::REVOCATION_CLIENT_SECRET),
        ]);
        self::assertResponseStatusCodeSame(200);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSame('no-cache', $this->client->getResponse()->headers->get('Pragma'));

        $revoked = $this->entityManager->getConnection()->fetchOne(
            'SELECT CASE WHEN revoked THEN 1 ELSE 0 END FROM oauth2_access_token WHERE identifier = :identifier',
            ['identifier' => $tokenId],
        );
        self::assertSame(1, filter_var($revoked, FILTER_VALIDATE_INT));
        $this->assertInactiveToken($token);
    }

    public function testMalformedSignedClaimsAndInvalidLifetimeAreInactive(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');
        $claims = $this->jwtClaims($token);
        $issuedAt = $claims['iat'] ?? null;
        self::assertIsNumeric($issuedAt);
        $issuedAt = (int) $issuedAt;

        $invalidTokens = [
            $this->replaceTokenClaim($token, 'aud', 'https://wrong-api.example'),
            $this->replaceTokenClaim($token, 'scope', 'appA.users.CREATE'),
            $this->replaceTokenClaim($token, 'client_id', 'different-client'),
            $this->replaceTokenClaim($token, 'unexpected', 'claim'),
            $this->replaceTokenClaim($token, 'nbf', $issuedAt - 1),
            $this->replaceTokenClaim($token, 'exp', $issuedAt + 301),
            $this->replaceTokenClaim($token, 'exp', 'not-a-timestamp'),
        ];

        foreach ($invalidTokens as $invalidToken) {
            $this->assertInactiveToken($invalidToken);
        }
    }

    public function testMissingOrInvalidBasicCredentialsDoNotExposeIntrospectedClaims(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');

        foreach ([null, $this->basicCredentials($this->appACredentialIdentifier, 'wrong-secret')] as $authorization) {
            $this->requestIntrospection($token, $authorization);

            self::assertResponseStatusCodeSame(401);
            self::assertSame(['error' => 'invalid_client'], $this->jsonResponse());
            self::assertSame('Basic', $this->client->getResponse()->headers->get('WWW-Authenticate'));
            self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        }
    }

    public function testDatabaseConnectionFailureReturnsTemporarilyUnavailableAndInvalidTokenRemainsInactive(): void
    {
        $connectionException = new ConnectionException(new PdoDriverException('Database unavailable', '08006'), null);
        $databaseState = new class {
            public bool $available = true;
        };
        $unavailableEntityManager = $this->createStub(EntityManagerInterface::class);
        $unavailableEntityManager->method('refresh')->willReturnCallback(
            static function (object $entity) use ($databaseState, $connectionException): void {
                if (!$databaseState->available && $entity instanceof ResourceServerCredential) {
                    throw $connectionException;
                }
            },
        );
        $container = static::getContainer();
        $credentials = $container->get(ResourceServerCredentialRepository::class);
        self::assertInstanceOf(ResourceServerCredentialRepository::class, $credentials);
        $passwordHasher = $container->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $passwordHasher);
        $verifier = $container->get(OidcAccessTokenVerifier::class);
        self::assertInstanceOf(OidcAccessTokenVerifier::class, $verifier);
        $stateValidator = $container->get(OidcAccessTokenStateValidator::class);
        self::assertInstanceOf(OidcAccessTokenStateValidator::class, $stateValidator);
        $scopeRegistry = $container->get(CiamScopeRegistry::class);
        self::assertInstanceOf(CiamScopeRegistry::class, $scopeRegistry);
        $clock = $container->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $concurrencyGate = $container->get(IntrospectionConcurrencyGateInterface::class);
        self::assertInstanceOf(IntrospectionConcurrencyGateInterface::class, $concurrencyGate);
        $ipLimiter = $container->get('limiter.oidc_introspection_ip');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ipLimiter);
        $resourceLimiter = $container->get('limiter.oidc_introspection_resource');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $resourceLimiter);
        $controller = new OidcTokenIntrospectionController(
            $credentials,
            $unavailableEntityManager,
            $passwordHasher,
            $verifier,
            $stateValidator,
            $scopeRegistry,
            $clock,
            $concurrencyGate,
            $ipLimiter,
            $resourceLimiter,
        );
        $controller->setContainer($container);

        $introspect = fn (): JsonResponse => $controller->__invoke(Request::create(
            '/introspect',
            'POST',
            ['token' => 'unknown-token'],
            server: [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'HTTP_AUTHORIZATION' => $this->appABasicCredentials(),
            ],
        ));

        $response = $introspect();
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('{"active":false}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        $databaseState->available = false;
        $response = $introspect();

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"temporarily_unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }

    public function testStatementFailureDuringCredentialLookupReturnsGenericTemporarilyUnavailable(): void
    {
        $databaseException = new ServerException(new PdoDriverException('Synthetic database failure', '08006'), null);
        $credentials = $this->createStub(ResourceServerCredentialLookupInterface::class);
        $credentials->method('findByIdentifier')->willThrowException($databaseException);
        $gate = static::getContainer()->get(IntrospectionConcurrencyGateInterface::class);
        self::assertInstanceOf(IntrospectionConcurrencyGateInterface::class, $gate);
        $controller = $this->createIntrospectionController($gate, credentials: $credentials);

        $response = $controller->__invoke(Request::create(
            '/introspect',
            'POST',
            ['token' => 'unknown-token'],
            server: [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'HTTP_AUTHORIZATION' => $this->appABasicCredentials(),
            ],
        ));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"temporarily_unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
        self::assertStringNotContainsString('Synthetic database failure', (string) $response->getContent());
    }

    public function testDriverFailureDuringTokenStatusValidationReturnsGenericTemporarilyUnavailable(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');
        $databaseException = new ServerException(new PdoDriverException('Synthetic database failure', '08006'), null);
        $unavailableEntityManager = $this->createStub(EntityManagerInterface::class);
        $unavailableEntityManager->method('refresh')->willReturnCallback(
            static function (object $entity) use ($databaseException): void {
                if ($entity instanceof RegisteredOidcClient) {
                    throw $databaseException;
                }
            },
        );
        $gate = static::getContainer()->get(IntrospectionConcurrencyGateInterface::class);
        self::assertInstanceOf(IntrospectionConcurrencyGateInterface::class, $gate);
        $controller = $this->createIntrospectionController($gate, entityManager: $unavailableEntityManager);

        $response = $controller->__invoke(Request::create(
            '/introspect',
            'POST',
            ['token' => $token],
            server: [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'HTTP_AUTHORIZATION' => $this->appABasicCredentials(),
            ],
        ));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"temporarily_unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
        self::assertStringNotContainsString('Synthetic database failure', (string) $response->getContent());
    }

    public function testRedisFactoryFailureDuringAcquireReturnsTemporarilyUnavailableWithoutCacheableResponse(): void
    {
        $gate = new RedisIntrospectionConcurrencyGate(new OidcRedisConnectionFactory('', ''));
        $controller = $this->createIntrospectionController($gate);

        $response = $controller->__invoke(Request::create(
            '/introspect',
            'POST',
            ['token' => 'unknown-token'],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
        ));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"temporarily_unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }

    public function testRedisReleaseFailureOverridesAnOtherwiseValidResponseWithTemporarilyUnavailable(): void
    {
        $gate = $this->createMock(IntrospectionConcurrencyGateInterface::class);
        $gate->expects(self::once())->method('acquire')->willReturn('0:'.str_repeat('a', 32));
        $gate->expects(self::once())
            ->method('release')
            ->with('0:'.str_repeat('a', 32))
            ->willThrowException(new \RedisException('Redis release failed.'));
        $controller = $this->createIntrospectionController($gate);

        $response = $controller->__invoke(Request::create(
            '/introspect',
            'POST',
            ['token' => 'unknown-token'],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
        ));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"temporarily_unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }

    public function testMalformedContentTypeBodyAndOversizedBodyAreRejected(): void
    {
        $credentials = $this->appABasicCredentials();
        $this->requestRawIntrospection('{"token":"unknown-token"}', 'application/json', $credentials);
        self::assertResponseStatusCodeSame(400);

        $this->requestRawIntrospection('token[]=unknown-token', 'application/x-www-form-urlencoded', $credentials);
        self::assertResponseStatusCodeSame(400);

        $this->requestRawIntrospection(str_repeat('a', 16385), 'application/x-www-form-urlencoded', $credentials);
        self::assertResponseStatusCodeSame(413);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
    }

    public function testInactiveClientAccountConsentAndResourceAreRejectedAsInactive(): void
    {
        $clientToken = $this->issueClientCredentialsToken('appA.users.READ');
        $clients = static::getContainer()->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clients);
        $serviceClient = $clients->findByClientId(self::SERVICE_CLIENT_ID);
        self::assertInstanceOf(RegisteredOidcClient::class, $serviceClient);
        $serviceClient->setActive(false);
        $this->entityManager->flush();
        $this->assertInactiveToken($clientToken);

        $serviceClient = $clients->findByClientId(self::SERVICE_CLIENT_ID);
        self::assertInstanceOf(RegisteredOidcClient::class, $serviceClient);
        $serviceClient->setActive(true);
        $this->entityManager->flush();

        $userToken = $this->issueUserAccessToken('openid appA.users.READ');
        $account = $this->entityManager->find(LocalAccount::class, $this->account->getId());
        self::assertInstanceOf(LocalAccount::class, $account);
        $this->account = $account;
        $this->account->setWorkflowState(AccountState::Disabled->value);
        $this->entityManager->flush();
        $this->assertInactiveToken($userToken);

        $this->account->setWorkflowState(AccountState::Active->value);
        $this->entityManager->flush();
        $userClient = $this->entityManager->find(RegisteredOidcClient::class, self::USER_CLIENT_ID);
        self::assertInstanceOf(RegisteredOidcClient::class, $userClient);
        $grants = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $grants);
        $consent = $grants->findForAccountAndClient($this->account, $userClient);
        self::assertInstanceOf(OidcConsentGrant::class, $consent);
        $this->entityManager->remove($consent);
        $this->entityManager->flush();
        $this->assertInactiveToken($userToken);

        $serviceClient = $clients->findByClientId(self::SERVICE_CLIENT_ID);
        self::assertInstanceOf(RegisteredOidcClient::class, $serviceClient);
        $serviceClient->setActive(true);
        $this->entityManager->flush();
        $resourceToken = $this->issueClientCredentialsToken('appA.users.READ');
        $resourceRepository = static::getContainer()->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $resourceRepository);
        $application = $resourceRepository->find('app_a');
        self::assertInstanceOf(ResourceApplication::class, $application);
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $application->setEnabled(false, $clock->now());
        $this->entityManager->flush();
        $this->assertInactiveToken($resourceToken);

        $application->setEnabled(true, $clock->now());
        $application->loadCatalogVersion($application->getCatalogVersion() + 1, $clock->now());
        $this->entityManager->flush();
        $this->assertInactiveToken($resourceToken);
    }

    public function testValidCredentialForInactiveMismatchedOrUnmappedResourceIsNotUnauthorized(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');
        $applications = static::getContainer()->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $applications);
        $application = $applications->find('app_a');
        self::assertInstanceOf(ResourceApplication::class, $application);
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);

        $application->setEnabled(false, $clock->now());
        $this->entityManager->flush();
        $this->requestIntrospection($token, $this->appABasicCredentials());
        $this->assertInactiveResponse();

        $application->setEnabled(true, $clock->now());
        $application->loadCatalogVersion($application->getCatalogVersion() + 1, $clock->now());
        $this->entityManager->flush();
        $this->requestIntrospection($token, $this->appABasicCredentials());
        $this->assertInactiveResponse();

        $scopeRegistry = static::getContainer()->get(CiamScopeRegistry::class);
        self::assertInstanceOf(CiamScopeRegistry::class, $scopeRegistry);
        $unmappedApplication = new ResourceApplication('unmapped_test', $scopeRegistry->version(), $clock->now());
        $unmappedApplication->setEnabled(true, $clock->now());
        $this->entityManager->persist($unmappedApplication);
        $this->entityManager->flush();
        $rotationService = static::getContainer()->get(ResourceServerCredentialRotationService::class);
        self::assertInstanceOf(ResourceServerCredentialRotationService::class, $rotationService);
        $unmappedCredential = $rotationService->rotate($unmappedApplication);
        $this->requestIntrospection($token, $this->basicCredentials(
            $unmappedCredential['credential']->getIdentifier(),
            $unmappedCredential['secret'],
        ));
        $this->assertInactiveResponse();
    }

    public function testRevokedAndExpiredResourceCredentialsRemainUnauthorized(): void
    {
        $token = $this->issueClientCredentialsToken('appA.users.READ');
        $credential = $this->entityManager->getRepository(ResourceServerCredential::class)
            ->findOneBy(['identifier' => $this->appACredentialIdentifier]);
        self::assertInstanceOf(ResourceServerCredential::class, $credential);
        $credential->revoke(new \DateTimeImmutable());
        $this->entityManager->flush();
        $this->requestIntrospection($token, $this->appABasicCredentials());
        self::assertResponseStatusCodeSame(401);
        self::assertSame('Basic', $this->client->getResponse()->headers->get('WWW-Authenticate'));

        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $hasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        $application = $this->entityManager->find(ResourceApplication::class, 'app_a');
        self::assertInstanceOf(ResourceApplication::class, $application);
        $expiredSecret = 'expired-test-only-secret';
        $expiredCredential = new ResourceServerCredential(
            $application,
            'rsc_'.bin2hex(random_bytes(16)),
            $hasher->hash($expiredSecret),
            $clock->now()->modify('-2 days'),
            $clock->now()->modify('-1 day'),
        );
        $this->entityManager->persist($expiredCredential);
        $this->entityManager->flush();
        $this->requestIntrospection($token, $this->basicCredentials($expiredCredential->getIdentifier(), $expiredSecret));
        self::assertResponseStatusCodeSame(401);
    }

    private function issueClientCredentialsToken(string $scope): string
    {
        $this->client->request('POST', '/token', [
            'grant_type' => 'client_credentials',
            'scope' => $scope,
        ], [], ['HTTP_AUTHORIZATION' => $this->basicCredentials(self::SERVICE_CLIENT_ID, self::SERVICE_CLIENT_SECRET)]);
        self::assertResponseStatusCodeSame(200, (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        $token = $tokens['access_token'] ?? null;
        self::assertIsString($token);

        return $token;
    }

    private function issueUserAccessToken(
        string $scope,
        string $clientId = self::USER_CLIENT_ID,
        ?string $clientSecret = null,
    ): string {
        $verifier = bin2hex(random_bytes(32));
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $redirectUri = 'https://introspection.example.test/callback';
        $query = [
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => $scope,
            'state' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(16)),
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ];
        $this->client->request('GET', '/authorize?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986));
        self::assertResponseRedirects();

        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        if (str_starts_with($location, '/signin')) {
            $crawler = $this->client->followRedirect();
            $form = $crawler->filter('form')->form([
                'email' => self::ACCOUNT_EMAIL,
                'password' => self::USER_CLIENT_SECRET,
            ]);
            $this->client->submit($form);
            self::assertResponseRedirects();
            $this->client->followRedirect();
            self::assertResponseRedirects();
        }

        $consent = $this->client->followRedirect();
        self::assertSelectorTextSame('h1', 'Review access request');
        $this->client->submit($consent->selectButton('Approve access')->form());
        self::assertResponseRedirects();
        $this->client->followRedirect();
        $callback = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($callback);
        $callbackQuery = parse_url($callback, PHP_URL_QUERY);
        self::assertIsString($callbackQuery);
        parse_str($callbackQuery, $parameters);
        $code = $parameters['code'] ?? null;
        self::assertIsString($code);

        $tokenRequest = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $verifier,
        ];
        $server = [];
        if ($clientSecret === null) {
            $tokenRequest['client_id'] = $clientId;
        } else {
            $server['HTTP_AUTHORIZATION'] = $this->basicCredentials($clientId, $clientSecret);
        }

        $this->client->request('POST', '/token', $tokenRequest, [], $server);
        self::assertResponseStatusCodeSame(200, (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        $token = $tokens['access_token'] ?? null;
        self::assertIsString($token);

        return $token;
    }

    private function requestIntrospection(string $token, ?string $authorization): void
    {
        $server = ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'];
        if ($authorization !== null) {
            $server['HTTP_AUTHORIZATION'] = $authorization;
        }

        $this->client->request('POST', '/introspect', ['token' => $token], [], $server);
    }

    private function createIntrospectionController(
        IntrospectionConcurrencyGateInterface $gate,
        ?ResourceServerCredentialLookupInterface $credentials = null,
        ?EntityManagerInterface $entityManager = null,
    ): OidcTokenIntrospectionController {
        $container = static::getContainer();
        $credentials ??= $container->get(ResourceServerCredentialLookupInterface::class);
        $passwordHasher = $container->get('league.oauth2_server.password_hasher');
        $verifier = $container->get(OidcAccessTokenVerifier::class);
        $stateValidator = $container->get(OidcAccessTokenStateValidator::class);
        $scopeRegistry = $container->get(CiamScopeRegistry::class);
        $clock = $container->get(ClockInterface::class);
        $ipLimiter = $container->get('limiter.oidc_introspection_ip');
        $resourceLimiter = $container->get('limiter.oidc_introspection_resource');

        self::assertInstanceOf(ResourceServerCredentialLookupInterface::class, $credentials);
        self::assertInstanceOf(PasswordHasherInterface::class, $passwordHasher);
        self::assertInstanceOf(OidcAccessTokenVerifier::class, $verifier);
        self::assertInstanceOf(OidcAccessTokenStateValidator::class, $stateValidator);
        self::assertInstanceOf(CiamScopeRegistry::class, $scopeRegistry);
        self::assertInstanceOf(ClockInterface::class, $clock);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ipLimiter);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $resourceLimiter);

        if ($entityManager !== null) {
            $tokens = $container->get(AccessTokenManagerInterface::class);
            $clients = $container->get(RegisteredOidcClientRepository::class);
            $accounts = $container->get(LocalAccountRepository::class);
            $consentGrants = $container->get(OidcConsentGrantRepository::class);
            $resourceApplications = $container->get(ResourceApplicationRepository::class);

            self::assertInstanceOf(AccessTokenManagerInterface::class, $tokens);
            self::assertInstanceOf(RegisteredOidcClientRepository::class, $clients);
            self::assertInstanceOf(LocalAccountRepository::class, $accounts);
            self::assertInstanceOf(OidcConsentGrantRepository::class, $consentGrants);
            self::assertInstanceOf(ResourceApplicationRepository::class, $resourceApplications);

            $stateValidator = new OidcAccessTokenStateValidator(
                tokens: $tokens,
                entityManager: $entityManager,
                clients: $clients,
                accounts: $accounts,
                consentGrants: $consentGrants,
                resourceApplications: $resourceApplications,
                scopeRegistry: $scopeRegistry,
                clock: $clock,
                identityPublicBaseUrl: $this->canonicalIssuer(),
            );
        }

        $controller = new OidcTokenIntrospectionController(
            $credentials,
            $entityManager ?? $this->entityManager,
            $passwordHasher,
            $verifier,
            $stateValidator,
            $scopeRegistry,
            $clock,
            $gate,
            $ipLimiter,
            $resourceLimiter,
        );
        $controller->setContainer($container);

        return $controller;
    }

    private function requestRawIntrospection(string $body, string $contentType, string $authorization): void
    {
        $this->client->request(
            'POST',
            '/introspect',
            [],
            [],
            ['CONTENT_TYPE' => $contentType, 'HTTP_AUTHORIZATION' => $authorization],
            $body,
        );
    }

    private function assertInactiveToken(string $token): void
    {
        $this->requestIntrospection($token, $this->appABasicCredentials());
        $this->assertInactiveResponse();
    }

    private function assertInactiveResponse(): void
    {
        self::assertResponseStatusCodeSame(200);
        self::assertSame('{"active":false}', (string) $this->client->getResponse()->getContent());
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
    }

    /** @return array<string, mixed> */
    private function jsonResponse(): array
    {
        $content = $this->client->getResponse()->getContent();
        self::assertIsString($content);
        $data = json_decode($content, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        /* @var array<string, mixed> $data */
        return $data;
    }

    /** @return array<string, mixed> */
    private function jwtClaims(string $jwt): array
    {
        $segments = explode('.', $jwt);
        self::assertCount(3, $segments);
        $encodedClaims = $segments[1] ?? '';
        $claimsJson = base64_decode(
            strtr($encodedClaims, '-_', '+/').str_repeat('=', (4 - strlen($encodedClaims) % 4) % 4),
            true,
        );
        self::assertIsString($claimsJson);
        $claims = json_decode($claimsJson, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($claims);

        /* @var array<string, mixed> $claims */
        return $claims;
    }

    private function replaceTokenClaim(string $jwt, string $claim, mixed $value): string
    {
        $claims = $this->jwtClaims($jwt);
        $claims[$claim] = $value;
        $encodedClaims = $this->encodeBase64Url(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $header = explode('.', $jwt)[0];
        $signingInput = $header.'.'.$encodedClaims;
        $signature = (new Sha256())->sign($signingInput, InMemory::plainText(self::$privateKey));

        return $signingInput.'.'.$this->encodeBase64Url($signature);
    }

    private function encodeBase64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function appABasicCredentials(): string
    {
        return $this->basicCredentials($this->appACredentialIdentifier, $this->appACredentialSecret);
    }

    private function basicCredentials(string $identifier, string $secret): string
    {
        return 'Basic '.base64_encode($identifier.':'.$secret);
    }

    /** @return non-empty-string */
    private function canonicalIssuer(): string
    {
        $issuer = $_SERVER['IDENTITY_PUBLIC_BASE_URL'] ?? $_ENV['IDENTITY_PUBLIC_BASE_URL'] ?? getenv('IDENTITY_PUBLIC_BASE_URL');
        self::assertIsString($issuer);
        $issuer = rtrim($issuer, '/');
        if ($issuer === '') {
            self::fail('The canonical issuer must not be empty.');
        }

        return $issuer;
    }

    private static function setTestEnvironmentVariable(string $name, string $value): void
    {
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv($name.'='.$value);
    }
}
