<?php

declare(strict_types=1);

namespace App\Tests\Functional\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Entity\RegisteredOidcClientType;
use App\Entity\ResourceApplication;
use App\EventSubscriber\OidcAuthorizationTokenTransactionSubscriber;
use App\Identity\AccountState;
use App\Identity\FirstPartyClientSyncService;
use App\Identity\ScopePolicySnapshotSyncService;
use App\Identity\SecretCipher;
use App\Oidc\CiamScopeRegistry;
use App\Oidc\OidcAccessTokenStateValidator;
use App\Oidc\OidcAuthorizationConsentStore;
use App\Oidc\OidcConsentGrantService;
use App\Repository\LocalAccountRepository;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Repository\ResourceApplicationRepository;
use App\Repository\ScopePolicySnapshotRepository;
use App\Tests\Support\Clock\TestAwareClock;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use DAMA\DoctrineTestBundle\PHPUnit\SkipDatabaseRollback;
use Doctrine\ORM\EntityManagerInterface;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermissiveValidAt;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\Process\Process;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class OidcProviderTest extends WebTestCase
{
    private const API_AUDIENCE = 'https://api.app-a.example';
    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private LocalAccount $account;
    private static string $previousJwksKeyId;
    /** @var non-empty-string */
    private static string $privateKey;
    /** @var non-empty-string */
    private static string $publicKey;
    private static int $nextTestIp = 10;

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
        $previousKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($previousKey);
        $previousDetails = openssl_pkey_get_details($previousKey);
        self::assertIsArray($previousDetails);
        self::assertIsString($previousDetails['key'] ?? null);

        self::setTestEnvironmentVariable('OAUTH_PRIVATE_KEY', $privateKey);
        self::setTestEnvironmentVariable('OAUTH_PUBLIC_KEY', $details['key']);
        self::setTestEnvironmentVariable('OAUTH_PASSPHRASE', '');
        self::setTestEnvironmentVariable('OAUTH_ENCRYPTION_KEY', bin2hex(random_bytes(16)));
        self::setTestEnvironmentVariable('OIDC_PREVIOUS_PUBLIC_KEYS', json_encode([$previousDetails['key']], JSON_THROW_ON_ERROR));
        self::setTestEnvironmentVariable('OIDC_CORS_ORIGINS', json_encode(['https://client.example.test'], JSON_THROW_ON_ERROR));
        self::$previousJwksKeyId = sha1($previousDetails['key']);
    }

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->client = static::createClient();
        $this->client->disableReboot();
        $this->client->setServerParameter('REMOTE_ADDR', '198.51.100.'.self::$nextTestIp++);
        $clientFailureCache = static::getContainer()->get('cache.oauth_client_failure_test');
        self::assertInstanceOf(\Psr\Cache\CacheItemPoolInterface::class, $clientFailureCache);
        $clientFailureCache->clear();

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
        $catalog = $container->getParameter('app.oidc.scope_registry');
        self::assertIsArray($catalog);
        $catalogVersion = $catalog['version'] ?? null;
        self::assertIsInt($catalogVersion);

        foreach (['app_a', 'app_b'] as $appKey) {
            $resourceApplication = new ResourceApplication($appKey, $catalogVersion, $testClock->now());
            $resourceApplication->setEnabled(true, $testClock->now());
            $entityManager->persist($resourceApplication);
        }

        $this->account = new LocalAccount('oidc-user@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $this->account);
        $this->account->setRegistrationNames('Ada', 'Lovelace');
        $this->account->setWorkflowState(AccountState::Active->value);
        $passwordHasher = $container->get(UserPasswordHasherInterface::class);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $passwordHasher);
        $this->account->setPasswordHash($passwordHasher->hashPassword($this->account, 'an oidc test password'));

        $client = new RegisteredOidcClient(name: 'OIDC test client', identifier: 'oidc-test-client', secret: null);
        $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $client->setRedirectUris(new RedirectUri('https://client.example.test/callback'));
        $client->setGrants(new Grant('authorization_code'), new Grant('refresh_token'));
        $client->setScopes(
            new Scope('openid'),
            new Scope('profile'),
            new Scope('email'),
            new Scope('appA.users.READ'),
            new Scope('appB.orders.READ'),
            new Scope('offline_access'),
        );
        $client->setActive(true);

        $secondClient = new RegisteredOidcClient(
            name: 'OIDC second client',
            identifier: 'oidc-second-client',
            secret: null,
        );
        $secondClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $secondClient->setRedirectUris(new RedirectUri('https://second-client.example.test/callback'));
        $secondClient->setGrants(new Grant('authorization_code'), new Grant('refresh_token'));
        $secondClient->setScopes(new Scope('openid'), new Scope('email'));
        $secondClient->setActive(true);

        $clientPasswordHasher = $container->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $clientPasswordHasher);
        $serviceClient = new RegisteredOidcClient(
            name: 'OIDC test API client',
            identifier: 'oidc-test-api-client',
            secret: $clientPasswordHasher->hash('test-only-client-secret'),
        );
        $serviceClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $this->account->getOrganization());
        $serviceClient->setGrants(new Grant('client_credentials'));
        $serviceClient->setScopes(new Scope('appA.users.READ'));
        $serviceClient->setActive(true);

        $this->entityManager->persist($this->account);
        $this->entityManager->persist($client);
        $this->entityManager->persist($secondClient);
        $this->entityManager->persist($serviceClient);
        $this->entityManager->flush();
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testDiscoveryAndPublishedJwksExposeCodeFlowMetadata(): void
    {
        $this->client->request('GET', '/.well-known/openid-configuration', [], [], [
            'HTTP_HOST' => 'spoofed.example.test',
        ]);

        self::assertResponseIsSuccessful();
        $metadata = $this->jsonResponse();
        self::assertSame($this->canonicalIssuer(), $metadata['issuer'] ?? null);
        self::assertSame($this->canonicalIssuer().'/authorize', $metadata['authorization_endpoint'] ?? null);
        self::assertSame($this->canonicalIssuer().'/token', $metadata['token_endpoint'] ?? null);
        self::assertSame($this->canonicalIssuer().'/.well-known/jwks.json', $metadata['jwks_uri'] ?? null);
        self::assertSame($this->canonicalIssuer().'/userinfo', $metadata['userinfo_endpoint'] ?? null);
        self::assertSame($this->canonicalIssuer().'/revoke', $metadata['revocation_endpoint'] ?? null);
        self::assertSame($this->canonicalIssuer().'/introspect', $metadata['introspection_endpoint'] ?? null);
        self::assertSame($this->canonicalIssuer().'/end-session', $metadata['end_session_endpoint'] ?? null);
        self::assertEqualsCanonicalizing(
            ['max-age=300', 'public'],
            array_map('trim', explode(',', (string) $this->client->getResponse()->headers->get('Cache-Control'))),
        );
        self::assertNull($this->client->getResponse()->headers->get('Set-Cookie'));
        self::assertSame(['code'], $metadata['response_types_supported'] ?? null);
        self::assertSame(['S256'], $metadata['code_challenge_methods_supported'] ?? null);
        self::assertSame(['client_secret_basic', 'none'], $metadata['token_endpoint_auth_methods_supported'] ?? null);
        $supportedScopes = $metadata['scopes_supported'] ?? null;
        $supportedClaims = $metadata['claims_supported'] ?? null;
        self::assertIsArray($supportedScopes);
        self::assertIsArray($supportedClaims);
        $configuredScopes = static::getContainer()->getParameter('app.oidc.available_scopes');
        self::assertIsArray($configuredScopes);
        self::assertSame($configuredScopes, $supportedScopes);
        self::assertContains('offline_access', $supportedScopes);
        self::assertContains('appA.users.READ', $supportedScopes);
        self::assertContains('appB.orders.READ', $supportedScopes);
        self::assertNotContains('api:read', $supportedScopes);
        self::assertNotContains('api:write', $supportedScopes);
        self::assertContains('name', $supportedClaims);
        self::assertContains('given_name', $supportedClaims);
        self::assertContains('family_name', $supportedClaims);
        $this->client->request('GET', '/.well-known/jwks.json');

        self::assertResponseIsSuccessful();
        self::assertEqualsCanonicalizing(
            ['max-age=300', 'public'],
            array_map('trim', explode(',', (string) $this->client->getResponse()->headers->get('Cache-Control'))),
        );
        self::assertNull($this->client->getResponse()->headers->get('Set-Cookie'));
        $jwks = $this->jsonResponse();
        $keys = $jwks['keys'] ?? null;
        self::assertIsArray($keys);
        self::assertCount(2, $keys);
        $currentKey = $keys[0] ?? null;
        $previousKey = $keys[1] ?? null;
        self::assertIsArray($currentKey);
        self::assertIsArray($previousKey);
        self::assertSame('RSA', $currentKey['kty'] ?? null);
        self::assertNotSame('', $currentKey['kid'] ?? '');
        self::assertSame(self::$previousJwksKeyId, $previousKey['kid'] ?? null);
    }

    public function testAuthorizationEndpointRejectsImplicitResponseTypes(): void
    {
        $this->signIn();
        $verifier = str_repeat('a', 64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        foreach (['id_token', 'id_token token'] as $responseType) {
            $this->client->request('GET', '/authorize?'.http_build_query([
                'client_id' => 'oidc-test-client',
                'redirect_uri' => 'https://client.example.test/callback',
                'response_type' => $responseType,
                'scope' => 'openid',
                'state' => bin2hex(random_bytes(16)),
                'nonce' => bin2hex(random_bytes(16)),
                'code_challenge' => $challenge,
                'code_challenge_method' => 'S256',
            ], '', '&', PHP_QUERY_RFC3986));

            self::assertSame(400, $this->client->getResponse()->getStatusCode());
            self::assertSame('text/html', strtok((string) $this->client->getResponse()->headers->get('Content-Type'), ';'));
            self::assertNull($this->client->getResponse()->headers->get('Location'));
            self::assertSelectorTextSame('h1', "We couldn't complete this sign-in");
            self::assertSelectorTextContains('[data-slot="alert-description"]', 'Check the application request');
            $responseBody = (string) $this->client->getResponse()->getContent();
            self::assertStringNotContainsString('access_token', $responseBody);
            self::assertStringNotContainsString('id_token', $responseBody);
        }
    }

    public function testAuthorizationCodePkceConsentAndUserInfoJourney(): void
    {
        $verifier = str_repeat('a', 64);
        $nonce = bin2hex(random_bytes(16));
        $authorization = $this->authorize($verifier, $nonce, scope: 'openid email offline_access');

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ], [], ['HTTP_HOST' => 'spoofed.example.test']);

        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['id_token'] ?? null);
        self::assertIsString($tokens['refresh_token'] ?? null);

        $accessTokenClaims = $this->jwtClaims($tokens['access_token']);
        $idTokenClaims = $this->jwtClaims($tokens['id_token']);
        $this->assertSignatureValid($tokens['access_token']);
        $this->assertSignatureValid($tokens['id_token']);
        self::assertSame($this->canonicalIssuer(), $accessTokenClaims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $accessTokenClaims['sub'] ?? null);
        $accessAudience = $accessTokenClaims['aud'] ?? null;
        self::assertSame([$this->canonicalIssuer().'/userinfo'], is_array($accessAudience) ? $accessAudience : [$accessAudience]);
        self::assertSame($this->canonicalIssuer(), $idTokenClaims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $idTokenClaims['sub'] ?? null);
        self::assertArrayNotHasKey('email', $idTokenClaims);
        self::assertArrayNotHasKey('name', $idTokenClaims);
        self::assertSame($nonce, $idTokenClaims['nonce'] ?? null);
        self::assertSame('oidc-test-client', $idTokenClaims['azp'] ?? null);
        self::assertIsString($idTokenClaims['sid'] ?? null);
        self::assertNotSame('', $idTokenClaims['sid']);
        $issuedAt = $idTokenClaims['iat'] ?? null;
        $expiresAt = $idTokenClaims['exp'] ?? null;
        self::assertIsNumeric($issuedAt);
        self::assertIsNumeric($expiresAt);
        self::assertLessThanOrEqual(time() + 1, (int) $issuedAt);
        self::assertGreaterThan((int) $issuedAt, (int) $expiresAt);
        self::assertLessThanOrEqual(300, (int) $expiresAt - (int) $issuedAt);
        $audience = $idTokenClaims['aud'] ?? null;
        self::assertSame(['oidc-test-client'], is_array($audience) ? $audience : [$audience]);
        $accessTokenHeader = $this->jwtHeader($tokens['access_token']);
        self::assertIsString($accessTokenHeader['kid'] ?? null);

        $this->client->request('GET', '/userinfo', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);

        self::assertResponseIsSuccessful();
        $userInfo = $this->jsonResponse();
        self::assertSame($idTokenClaims['sub'], $userInfo['sub']);
        self::assertArrayNotHasKey('name', $userInfo);
        self::assertSame('oidc-user@example.test', $userInfo['email'] ?? null);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));

        $this->client->request('GET', '/.well-known/jwks.json');
        $jwks = $this->jsonResponse();
        self::assertContains($accessTokenHeader['kid'], $this->jwksKeyIds($jwks));

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $tokens['refresh_token'],
        ]);
        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        self::assertIsString($this->jsonResponse()['access_token'] ?? null);

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertSame(400, $this->client->getResponse()->getStatusCode());
    }

    public function testPublicClientExchangesAuthorizationCodeWithoutASecret(): void
    {
        $client = $this->registeredClient('oidc-test-client');
        self::assertSame(RegisteredOidcClientType::Public, $client->getClientType());
        self::assertSame('none', $client->getTokenEndpointAuthMethod());

        $verifier = str_repeat('u', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)));
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['id_token'] ?? null);
    }

    public function testPublicClientRejectsHttpBasicCredentialsAtTokenEndpoint(): void
    {
        $client = $this->registeredClient('oidc-test-client');
        self::assertSame(RegisteredOidcClientType::Public, $client->getClientType());
        self::assertSame('none', $client->getTokenEndpointAuthMethod());

        $verifier = str_repeat('b', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)));
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-client:unexpected-secret'),
        ]);

        self::assertResponseStatusCodeSame(401);
        $response = $this->jsonResponse();
        self::assertSame('invalid_client', $response['error'] ?? null);
        self::assertArrayNotHasKey('access_token', $response);
        self::assertArrayNotHasKey('id_token', $response);
    }

    public function testPublicClientRejectsBodyClientSecretAtTokenEndpoint(): void
    {
        $client = $this->registeredClient('oidc-test-client');
        self::assertSame(RegisteredOidcClientType::Public, $client->getClientType());
        self::assertSame('none', $client->getTokenEndpointAuthMethod());

        $verifier = str_repeat('c', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)));
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'client_secret' => 'unexpected-secret',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseStatusCodeSame(401);
        $response = $this->jsonResponse();
        self::assertSame('invalid_client', $response['error'] ?? null);
        self::assertArrayNotHasKey('access_token', $response);
        self::assertArrayNotHasKey('id_token', $response);
    }

    public function testProfileScopeReturnsDisplayNameInIdTokenAndUserInfo(): void
    {
        $verifier = str_repeat('p', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid profile',
        );

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        $idToken = $tokens['id_token'] ?? null;
        $accessToken = $tokens['access_token'] ?? null;
        self::assertIsString($idToken);
        self::assertIsString($accessToken);
        $idTokenClaims = $this->jwtClaims($idToken);
        self::assertArrayNotHasKey('email', $idTokenClaims);
        self::assertArrayNotHasKey('name', $idTokenClaims);
        $idAudience = $idTokenClaims['aud'] ?? null;
        self::assertSame(['oidc-test-client'], is_array($idAudience) ? $idAudience : [$idAudience]);
        $accessAudience = $this->jwtClaims($accessToken)['aud'] ?? null;
        self::assertSame(
            [$this->canonicalIssuer().'/userinfo'],
            is_array($accessAudience) ? $accessAudience : [$accessAudience],
        );
        self::assertNotContains('oidc-test-client', is_array($accessAudience) ? $accessAudience : [$accessAudience]);

        $this->client->request('GET', '/userinfo', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$accessToken,
        ]);

        self::assertResponseIsSuccessful();
        $userInfo = $this->jsonResponse();
        self::assertSame('Ada Lovelace', $userInfo['name'] ?? null);
        self::assertArrayNotHasKey('email', $userInfo);

        $wrongAudienceToken = $this->replaceJwtClaim($accessToken, 'aud', self::API_AUDIENCE);
        $this->client->request('GET', '/userinfo', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$wrongAudienceToken,
        ]);
        self::assertResponseStatusCodeSame(401);
    }

    public function testUserInfoUsesConfiguredIdentityClaimsInsteadOfFixedScopeMappings(): void
    {
        $container = static::getContainer();
        $catalogValue = $container->getParameter('app.oidc.scope_registry');
        self::assertIsArray($catalogValue);

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = $catalogValue;
        $profileScope = $catalog['identity_scopes']['profile'];
        $profileScope['claims'] = ['given_name'];
        $catalog['identity_scopes']['profile'] = $profileScope;
        $emailScope = $catalog['identity_scopes']['email'];
        $emailScope['claims'] = ['family_name'];
        $catalog['identity_scopes']['email'] = $emailScope;
        $container->set(CiamScopeRegistry::class, new CiamScopeRegistry($catalog, $this->canonicalIssuer()));

        foreach (['app_a', 'app_b'] as $appKey) {
            $resourceApplication = $this->entityManager->find(ResourceApplication::class, $appKey);
            self::assertInstanceOf(ResourceApplication::class, $resourceApplication);
            $this->entityManager->remove($resourceApplication);
        }
        $this->entityManager->flush();

        $verifier = str_repeat('c', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid profile email',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $accessToken = $this->jsonResponse()['access_token'] ?? null;
        self::assertIsString($accessToken);
        $this->client->request('GET', '/userinfo', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$accessToken,
        ]);

        self::assertResponseIsSuccessful();
        $userInfo = $this->jsonResponse();
        self::assertSame($this->account->getSubjectId(), $userInfo['sub'] ?? null);
        self::assertSame('Ada', $userInfo['given_name'] ?? null);
        self::assertSame('Lovelace', $userInfo['family_name'] ?? null);
        self::assertArrayNotHasKey('name', $userInfo);
        self::assertArrayNotHasKey('email', $userInfo);
    }

    public function testApiConsumerValidatesAuthorizationCodeAccessTokenFromJwks(): void
    {
        $verifier = str_repeat('h', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid email appA.users.READ',
        );

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        $accessToken = $tokens['access_token'];

        $this->client->request('GET', '/.well-known/jwks.json');
        self::assertResponseIsSuccessful();
        $jwks = $this->jsonResponse();

        $claims = $this->jwtClaims($accessToken);
        self::assertSame($this->canonicalIssuer(), $claims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $claims['sub'] ?? null);
        self::assertSame('oidc-test-client', $claims['client_id'] ?? null);
        $audiences = $claims['aud'] ?? null;
        self::assertSame(
            [self::API_AUDIENCE, $this->canonicalIssuer().'/userinfo'],
            is_array($audiences) ? $audiences : [$audiences],
        );
        self::assertNotContains('oidc-test-client', is_array($audiences) ? $audiences : [$audiences]);
        $scopes = $claims['scope'] ?? null;
        self::assertIsString($scopes);
        self::assertContains('appA.users.READ', explode(' ', $scopes));
        self::assertSame('at+jwt', $this->jwtHeader($accessToken)['typ'] ?? null);

        $header = $this->jwtHeader($accessToken);
        $keyId = $header['kid'] ?? null;
        self::assertIsString($keyId);
        if ($keyId === '') {
            self::fail('The provider returned an empty key identifier.');
        }
        self::assertNotNull($this->jwksPublicKeyForKid($jwks, $keyId));

        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        self::assertTrue($this->consumerAcceptsAccessToken($accessToken, $jwks, $now));

        $segments = explode('.', $accessToken);
        self::assertCount(3, $segments);
        $signature = $segments[2] ?? null;
        self::assertIsString($signature);
        self::assertNotSame('', $signature);
        $segments[2] = ($signature[0] === 'A' ? 'B' : 'A').substr($signature, 1);
        self::assertFalse($this->consumerAcceptsAccessToken(implode('.', $segments), $jwks, $now));

        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken('unknown-key-id', $this->canonicalIssuer(), self::API_AUDIENCE, $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, 'https://wrong-issuer.example.test', self::API_AUDIENCE, $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, $this->canonicalIssuer(), 'https://wrong-api.example', $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, $this->canonicalIssuer(), self::API_AUDIENCE, $now, ['appA.users.CREATE']),
            $jwks,
            $now,
        ));

        $expiration = $claims['exp'] ?? null;
        self::assertIsNumeric($expiration);
        $afterExpiration = new \DateTimeImmutable('@'.((int) $expiration + 1));
        self::assertFalse($this->consumerAcceptsAccessToken($accessToken, $jwks, $afterExpiration));
    }

    public function testAuthorizationCodeRejectsIncorrectPkceVerifier(): void
    {
        $verifier = str_repeat('a', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)));

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => str_repeat('b', 64),
        ]);

        self::assertSame(400, $this->client->getResponse()->getStatusCode());
        self::assertSame('invalid_grant', $this->jsonResponse()['error'] ?? null);
    }

    public function testAuthorizationCodePkceResumesAfterMfaAndConsent(): void
    {
        $container = static::getContainer();
        $clock = $container->get(ClockInterface::class);
        $cipher = $container->get(SecretCipher::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        self::assertInstanceOf(SecretCipher::class, $cipher);

        $secret = TOTP::create(clock: $clock)->getSecret();
        $this->account->setTotpSecret($cipher->encrypt($secret));
        $this->account->setTotpEnabled(true);
        $this->entityManager->flush();

        $accountId = $this->account->getId();
        self::assertNotNull($accountId);
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $this->account->getEmail()));
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);

        $remoteAddress = sprintf('198.51.100.%d', self::$nextTestIp++);
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $remoteAddress);

        $verifier = str_repeat('c', 64);
        $state = bin2hex(random_bytes(16));
        $nonce = bin2hex(random_bytes(16));
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $query = [
            'client_id' => 'oidc-test-client',
            'redirect_uri' => 'https://client.example.test/callback',
            'response_type' => 'code',
            'scope' => 'openid email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ];
        $queryString = http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        $this->client->request('GET', '/authorize?'.$queryString);

        self::assertResponseRedirects();
        self::assertSame('/signin', parse_url((string) $this->client->getResponse()->headers->get('Location'), PHP_URL_PATH));
        $login = $this->client->followRedirect();
        $form = $login->filter('form')->form([
            'email' => 'oidc-user@example.test',
            'password' => 'an oidc test password',
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects('/signin/mfa');

        $session = $this->client->getRequest()->getSession();
        self::assertArrayNotHasKey('_security_main', $session->all());
        $targetPath = $session->get('_security.main.target_path');
        self::assertIsString($targetPath);
        self::assertSame('/authorize', parse_url($targetPath, PHP_URL_PATH));
        parse_str((string) parse_url($targetPath, PHP_URL_QUERY), $savedParameters);
        ksort($query);
        ksort($savedParameters);
        self::assertSame($query, $savedParameters);

        $mfa = $this->client->followRedirect();
        $csrfToken = $mfa->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $code = TOTP::createFromSecret($secret, $clock)->at(max(0, $clock->now()->getTimestamp()));
        $this->client->request('POST', '/signin/mfa', ['otp_code' => $code, '_csrf_token' => $csrfToken]);

        self::assertResponseRedirects();
        $authorizationLocation = (string) $this->client->getResponse()->headers->get('Location');
        self::assertSame('/authorize', parse_url($authorizationLocation, PHP_URL_PATH));
        parse_str((string) parse_url($authorizationLocation, PHP_URL_QUERY), $resumedParameters);
        ksort($resumedParameters);
        self::assertSame($query, $resumedParameters);
        self::assertArrayNotHasKey('code', $resumedParameters);

        $this->client->followRedirect();
        self::assertResponseRedirects();
        $consentPath = parse_url((string) $this->client->getResponse()->headers->get('Location'), PHP_URL_PATH);
        self::assertIsString($consentPath);
        self::assertStringStartsWith('/oidc/consent/', $consentPath);
        $consent = $this->client->followRedirect();
        self::assertSelectorTextSame('h1', 'Review access request');
        self::assertSelectorTextContains('main', 'Requesting OAuth client');
        self::assertSelectorTextContains('main', 'OIDC test client');
        self::assertSelectorExists('[data-slot="card"][role="region"][aria-labelledby="page-title"]');
        self::assertSelectorExists('[data-slot="alert"][role="status"] [data-slot="alert-title"]');
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Review before granting access');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'Cancel if you do not recognize this application');
        self::assertSelectorExists('section[aria-label="Identity information"] ul li');
        self::assertStringNotContainsString('code=', (string) $this->client->getResponse()->getContent());

        $this->client->submit($consent->selectButton('Approve access')->form());
        self::assertResponseRedirects();
        $consentedAuthorization = (string) $this->client->getResponse()->headers->get('Location');
        self::assertSame('/authorize', parse_url($consentedAuthorization, PHP_URL_PATH));
        parse_str((string) parse_url($consentedAuthorization, PHP_URL_QUERY), $consentedParameters);
        self::assertArrayNotHasKey('code', $consentedParameters);

        $this->client->followRedirect();
        self::assertResponseRedirects();
        $callbackLocation = (string) $this->client->getResponse()->headers->get('Location');
        self::assertStringStartsWith('https://client.example.test/callback?', $callbackLocation);
        parse_str((string) parse_url($callbackLocation, PHP_URL_QUERY), $callbackParameters);
        self::assertIsString($callbackParameters['code'] ?? null);
        self::assertSame($state, $callbackParameters['state'] ?? null);
    }

    public function testApprovedConsentIsReusedAfterStartingANewSession(): void
    {
        $this->signIn();
        $this->approveConsent($this->requestConsentPage());

        $this->client->getCookieJar()->clear();
        $this->signIn();
        $this->client->request('GET', $this->authorizationUrl());

        self::assertResponseRedirects();
        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertStringStartsWith('https://client.example.test/callback?', $location);
        self::assertStringNotContainsString('/oidc/consent/', $location);
    }

    public function testNewScopesRequireConsentAndAreMergedAfterApproval(): void
    {
        $this->signIn();
        $this->approveConsent($this->requestConsentPage());

        $consent = $this->requestConsentPage(scope: 'openid email appA.users.READ');
        self::assertSelectorTextContains('main', 'appA.users.READ');
        $this->approveConsent($consent);

        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);
        $grant = $repository->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($grant);
        self::assertSame(['openid', 'email', 'appA.users.READ'], $grant->getScopes());
        self::assertGreaterThanOrEqual($grant->getCreatedAt(), $grant->getUpdatedAt());
    }

    public function testRepeatedConsentScopeMergesRemainPersisted(): void
    {
        $service = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $service);
        $client = $this->registeredClient('oidc-test-client');
        $configurationFingerprint = $client->getConsentConfigurationFingerprint();

        self::assertSame(1, $service->grantScopes($this->account, 'oidc-test-client', ['openid', 'email'], $configurationFingerprint, 0));
        self::assertSame(2, $service->grantScopes($this->account, 'oidc-test-client', ['email', 'appA.users.READ'], $configurationFingerprint, 1));
        self::assertSame(2, $service->grantScopes($this->account, 'oidc-test-client', ['appA.users.READ'], $configurationFingerprint, 2));

        $accountId = $this->account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $account);

        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);
        $grant = $repository->findForAccountAndClient($account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($grant);
        self::assertSame(['openid', 'email', 'appA.users.READ'], $grant->getScopes());
    }

    public function testConsentDisplaysConfiguredApiNamesScopeIdsAndDescriptions(): void
    {
        $this->signIn();
        $consent = $this->requestConsentPage(scope: 'openid appA.users.READ appB.orders.READ');

        self::assertSelectorTextContains('main', 'Requesting OAuth client');
        self::assertSelectorTextContains('main', 'OIDC test client');
        self::assertSelectorTextContains('main', 'Identity information');
        self::assertSelectorTextContains('main', 'Application A API');
        self::assertSelectorTextContains('main', 'Application B API');
        self::assertSelectorTextContains('main', 'openid');
        self::assertSelectorTextContains('main', 'Authenticate the end user and share a stable subject identifier.');
        self::assertSelectorTextContains('main', 'appA.users.READ');
        self::assertSelectorTextContains('main', 'Read users.');
        self::assertSelectorTextContains('main', 'appB.orders.READ');
        self::assertSelectorTextContains('main', 'Read orders.');
        self::assertCount(3, $consent->filter('code'));
    }

    public function testConsentFailsClosedWhenPendingScopeHasNoEnabledMetadata(): void
    {
        $this->signIn();
        $this->requestConsentPage();
        $store = static::getContainer()->get(OidcAuthorizationConsentStore::class);
        self::assertInstanceOf(OidcAuthorizationConsentStore::class, $store);
        $request = $this->client->getRequest();
        $ticket = $store->create($request, $this->account, $this->registeredClient('oidc-test-client'), ['openid', 'removed.scope.READ']);

        $this->client->request('GET', '/oidc/consent/'.$ticket);
        self::assertResponseStatusCodeSame(404);
        self::assertStringNotContainsString('removed.scope.READ', (string) $this->client->getResponse()->getContent());

        $this->client->request('POST', '/oidc/consent/'.$ticket, ['_token' => 'invalid', 'decision' => 'approve']);
        self::assertResponseStatusCodeSame(404);
    }

    public function testDeniedConsentIsNotPersisted(): void
    {
        $this->signIn();
        $consent = $this->requestConsentPage();
        $this->client->submit($consent->selectButton('Cancel')->form());
        self::assertResponseRedirects();
        $this->client->followRedirect();
        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertSelectorTextContains('h1', "We couldn't complete this sign-in");

        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);
        self::assertNull($repository->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-client')));

        $this->requestConsentPage();
    }

    public function testConsentGrantsAreIsolatedByAccountAndClient(): void
    {
        $this->signIn();
        $this->approveConsent($this->requestConsentPage());

        $otherAccount = new LocalAccount('other-oidc-user@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $otherAccount);
        $otherAccount->setWorkflowState(AccountState::Active->value);
        $this->entityManager->persist($otherAccount);
        $this->entityManager->flush();
        $grantRepository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $grantRepository);
        self::assertNull($grantRepository->findForAccountAndClient($otherAccount, $this->registeredClient('oidc-test-client')));

        $grantService = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $grantService);
        $registeredClient = $this->registeredClient('oidc-test-client');
        $configurationFingerprint = $registeredClient->getConsentConfigurationFingerprint();
        self::assertTrue($grantService->hasGrantedScopes($this->account, $registeredClient, ['openid']));
        self::assertFalse($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['openid']));
        self::assertSame(1, $grantService->grantScopes($otherAccount, 'oidc-test-client', ['profile'], $configurationFingerprint, 0));
        self::assertTrue($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['profile']));
        self::assertFalse($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['openid']));
        self::assertTrue($grantService->hasGrantedScopes($this->account, $registeredClient, ['openid']));

        $secondClientConsent = $this->requestConsentPage(
            clientId: 'oidc-second-client',
            redirectUri: 'https://second-client.example.test/callback',
        );
        self::assertSelectorTextSame('h1', 'Review access request');
        self::assertSelectorTextContains('main', 'OIDC second client');
    }

    public function testAuthorizationEndpointRejectsMissingPkceChallenge(): void
    {
        $this->signIn();
        $this->client->request('GET', '/authorize?'.http_build_query([
            'client_id' => 'oidc-test-client',
            'redirect_uri' => 'https://client.example.test/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(16)),
        ], '', '&', PHP_QUERY_RFC3986));

        self::assertSame(400, $this->client->getResponse()->getStatusCode());
    }

    public function testAuthorizationEndpointRejectsUnregisteredRedirectUri(): void
    {
        $this->signIn();
        $verifier = str_repeat('c', 64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $this->client->request('GET', '/authorize?'.http_build_query([
            'client_id' => 'oidc-test-client',
            'redirect_uri' => 'https://attacker.example.test/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(16)),
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986));

        self::assertSame(401, $this->client->getResponse()->getStatusCode());
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertSame('text/html', strtok((string) $this->client->getResponse()->headers->get('Content-Type'), ';'));
        self::assertSelectorTextContains('h1', "We couldn't complete this sign-in");
        self::assertStringNotContainsString('attacker.example.test', (string) $this->client->getResponse()->getContent());
    }

    public function testAuthorizationEndpointAcceptsSpaceDelimitedScopes(): void
    {
        $verifier = str_repeat('s', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid profile offline_access',
        );

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['refresh_token'] ?? null);
        $scopes = $this->jwtClaims($tokens['access_token'])['scope'] ?? null;
        self::assertIsString($scopes);
        self::assertSame(['openid', 'profile', 'offline_access'], explode(' ', $scopes));
    }

    public function testAuthorizationEndpointReappliesDefaultScopesWhenScopeIsOmitted(): void
    {
        $verifier = str_repeat('d', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: null,
        );

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        $scopes = $this->jwtClaims($tokens['access_token'])['scope'] ?? null;
        self::assertIsString($scopes);
        $defaultScopes = static::getContainer()->getParameter('league.oauth2_server.scopes.default');
        self::assertIsArray($defaultScopes);
        self::assertSame(implode(' ', $defaultScopes), $scopes);
    }

    public function testAuthorizationEndpointAcceptsASingleScope(): void
    {
        $authorization = $this->authorize(
            str_repeat('u', 64),
            bin2hex(random_bytes(16)),
            scope: 'openid',
        );

        self::assertNotSame('', $authorization['code']);
    }

    public function testAppAWebIdentityOnlyTokenUsesOnlyTheUserInfoAudience(): void
    {
        $synchronizer = static::getContainer()->get(FirstPartyClientSyncService::class);
        self::assertInstanceOf(FirstPartyClientSyncService::class, $synchronizer);
        $configuredClients = static::getContainer()->getParameter('app.ciam.first_party_clients');
        self::assertIsArray($configuredClients);
        $configuredClients['app_a_web']['redirect_uris'] = ['https://client.example.test/callback'];
        $results = $synchronizer->synchronize($configuredClients, false, true);
        self::assertIsString($results[0]['secret'] ?? null);
        $secret = $results[0]['secret'];

        $authorization = $this->authorize(
            str_repeat('w', 64),
            bin2hex(random_bytes(16)),
            clientId: 'app_a_web',
            clientName: 'Application A web',
            scope: 'openid email',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => str_repeat('w', 64),
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('app_a_web:'.$secret),
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['id_token'] ?? null);
        $accessToken = $this->jwtClaims($tokens['access_token']);
        $idToken = $this->jwtClaims($tokens['id_token']);
        self::assertSame('app_a_web', $accessToken['client_id'] ?? null);
        self::assertSame('openid email', $accessToken['scope'] ?? null);
        self::assertArrayNotHasKey('scopes', $accessToken);
        $audiences = $accessToken['aud'] ?? null;
        self::assertSame(
            [$this->canonicalIssuer().'/userinfo'],
            is_array($audiences) ? $audiences : [$audiences],
        );
        self::assertNotContains('app_a_web', is_array($audiences) ? $audiences : [$audiences]);
        $idAudiences = $idToken['aud'] ?? null;
        self::assertSame(['app_a_web'], is_array($idAudiences) ? $idAudiences : [$idAudiences]);
    }

    public function testPublicFirstPartyClientUsesNoTokenAuthenticationAndRejectsCredentials(): void
    {
        $synchronizer = static::getContainer()->get(FirstPartyClientSyncService::class);
        self::assertInstanceOf(FirstPartyClientSyncService::class, $synchronizer);
        $configuredClients = static::getContainer()->getParameter('app.ciam.first_party_clients');
        self::assertIsArray($configuredClients);
        $configuredClients['app_a_web']['client_type'] = 'public';
        $configuredClients['app_a_web']['token_endpoint_auth_method'] = 'none';
        $configuredClients['app_a_web']['redirect_uris'] = ['https://client.example.test/callback'];

        $results = $synchronizer->synchronize($configuredClients, false, true);
        self::assertNull($results[0]['secret']);
        $client = $this->registeredClient('app_a_web');
        self::assertSame(RegisteredOidcClientType::Public, $client->getClientType());
        self::assertNull($client->getSecret());
        self::assertSame('none', $client->getTokenEndpointAuthMethod());
        self::assertTrue($client->isPkceRequired());

        $verifier = str_repeat('p', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            clientId: 'app_a_web',
            clientName: 'Application A web',
            scope: 'openid email',
            prompt: 'consent',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'app_a_web',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        self::assertIsString($this->jsonResponse()['access_token'] ?? null);

        $basicVerifier = str_repeat('b', 64);
        $basicAuthorization = $this->authorize(
            $basicVerifier,
            bin2hex(random_bytes(16)),
            clientId: 'app_a_web',
            clientName: 'Application A web',
            scope: 'openid email',
            prompt: 'consent',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'app_a_web',
            'code' => $basicAuthorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $basicVerifier,
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('app_a_web:unexpected-secret'),
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);

        $bodySecretVerifier = str_repeat('s', 64);
        $bodySecretAuthorization = $this->authorize(
            $bodySecretVerifier,
            bin2hex(random_bytes(16)),
            clientId: 'app_a_web',
            clientName: 'Application A web',
            scope: 'openid email',
            prompt: 'consent',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'app_a_web',
            'client_secret' => 'unexpected-secret',
            'code' => $bodySecretAuthorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $bodySecretVerifier,
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);
        self::assertArrayNotHasKey('access_token', $this->jsonResponse());
    }

    public function testAuthorizationEndpointRejectsCommaDelimitedScopes(): void
    {
        $this->signIn();
        $this->client->request('GET', $this->authorizationUrl(scope: 'openid,profile,offline_access', accessType: 'offline'));

        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertSelectorNotExists('form[action^="/oidc/consent/"]');
        $returnLink = $this->client->getCrawler()->filter('main a')->last()->attr('href');
        self::assertIsString($returnLink);
        parse_str((string) parse_url($returnLink, PHP_URL_QUERY), $returnQuery);
        self::assertSame('invalid_scope', $returnQuery['error'] ?? null);
    }

    public function testScopeRequestsAreRejectedAsAWholeForUnknownAndClientDisallowedScopes(): void
    {
        $this->signIn();

        foreach (['openid,api:read', 'openid,api:write', 'openid,unknown:scope', 'openid,,email', 'openid,', ',openid'] as $scope) {
            $this->client->request('GET', $this->authorizationUrl(scope: $scope));

            self::assertResponseStatusCodeSame(400);
            self::assertNull($this->client->getResponse()->headers->get('Location'));
            self::assertSelectorTextContains('h1', "We couldn't complete this sign-in");
            self::assertSelectorNotExists('form[action^="/oidc/consent/"]');
        }

        $this->client->request('GET', $this->authorizationUrl(
            'oidc-second-client',
            'https://second-client.example.test/callback',
            'openid',
            accessType: 'offline',
        ));

        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertSelectorNotExists('form[action^="/oidc/consent/"]');
    }

    public function testAuthorizationErrorOffersOnlyValidatedStateContinuation(): void
    {
        $this->signIn();
        $state = 'oidc-state-'.bin2hex(random_bytes(8));
        $url = $this->authorizationUrl(scope: 'openid api:write');
        $query = [];
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $query['state'] = $state;
        $this->client->request('GET', '/authorize?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986));

        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertSelectorExists('[data-slot="card"][role="region"][aria-labelledby="page-title"]');
        self::assertSelectorExists('[data-slot="alert"][role="alert"] [data-slot="alert-title"]');
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Authorization request could not be completed');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'permissions that are not available');
        $returnLink = $this->client->getCrawler()->filter('main a')->last()->attr('href');
        self::assertIsString($returnLink);
        self::assertStringStartsWith('https://client.example.test/callback?', $returnLink);
        $returnQuery = [];
        parse_str((string) parse_url($returnLink, PHP_URL_QUERY), $returnQuery);
        self::assertSame('invalid_scope', $returnQuery['error'] ?? null);
        self::assertSame($state, $returnQuery['state'] ?? null);

        $unregisteredQuery = $query;
        $unregisteredQuery['redirect_uri'] = 'https://attacker.example.test/callback';
        $this->client->request('GET', '/authorize?'.http_build_query($unregisteredQuery, '', '&', PHP_QUERY_RFC3986));

        self::assertResponseStatusCodeSame(401);
        self::assertNull($this->client->getResponse()->headers->get('Location'));
        self::assertCount(0, $this->client->getCrawler()->filter('main a'));
        self::assertStringNotContainsString('attacker.example.test', (string) $this->client->getResponse()->getContent());
    }

    public function testPromptConsentForcesConsentAfterPriorApproval(): void
    {
        $this->signIn();
        $this->approveConsent($this->requestConsentPage());

        $this->requestConsentPage(prompt: 'consent');

        self::assertSelectorTextSame('h1', 'Review access request');
        self::assertSelectorExists('input[name="_token"]');
    }

    public function testAuthorizationCodeDoesNotReturnRefreshTokenWithoutOfflineAccess(): void
    {
        $verifier = str_repeat('r', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)), scope: 'openid email');
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        self::assertArrayNotHasKey('refresh_token', $this->jsonResponse());
    }

    public function testOfflineAccessCompatibilityAliasRevocationAndFiveMinuteJwtLimitation(): void
    {
        $verifier = str_repeat('o', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid email appA.users.READ',
            accessType: 'offline',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['refresh_token'] ?? null);
        $accessToken = $tokens['access_token'];
        $refreshToken = $tokens['refresh_token'];
        $claims = $this->jwtClaims($accessToken);
        $scopes = $claims['scope'] ?? null;
        self::assertIsString($scopes);
        self::assertContains('offline_access', explode(' ', $scopes));
        self::assertArrayNotHasKey('scopes', $claims);
        self::assertIsNumeric($claims['iat'] ?? null);
        self::assertIsNumeric($claims['exp'] ?? null);
        self::assertLessThanOrEqual(300, (int) $claims['exp'] - (int) $claims['iat']);

        $this->client->request('GET', '/.well-known/jwks.json');
        $jwks = $this->jsonResponse();
        $validationTime = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        self::assertTrue($this->consumerAcceptsAccessToken($accessToken, $jwks, $validationTime));

        $revocationRequest = [
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
            'client_id' => 'oidc-test-client',
        ];
        $this->client->request('POST', '/revoke', $revocationRequest);
        self::assertResponseStatusCodeSame(200);
        self::assertSame('', $this->client->getResponse()->getContent());

        $this->client->request('POST', '/revoke', $revocationRequest);
        self::assertResponseStatusCodeSame(200);

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $refreshToken,
        ]);
        self::assertResponseStatusCodeSame(400);
        self::assertSame('invalid_grant', $this->jsonResponse()['error'] ?? null);

        $this->client->request('GET', '/userinfo', [], [], ['HTTP_AUTHORIZATION' => 'Bearer '.$accessToken]);
        self::assertResponseStatusCodeSame(401);
        self::assertTrue($this->consumerAcceptsAccessToken($accessToken, $jwks, $validationTime));
    }

    public function testRefreshTokenCanOnlyNarrowTheExplicitlyConsentedOriginalScopes(): void
    {
        $verifier = str_repeat('n', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid appA.users.READ offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertResponseIsSuccessful();
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['refresh_token'] ?? null);
        $consents = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $consents);
        $consent = $consents->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($consent);
        self::assertContains('offline_access', $consent->getScopes());

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $tokens['refresh_token'],
            'scope' => 'openid appA.users.READ appB.orders.READ offline_access',
        ]);
        self::assertResponseStatusCodeSame(400);
        self::assertSame('invalid_scope', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $tokens['refresh_token'],
            'scope' => 'appA.users.READ offline_access',
        ]);
        self::assertResponseIsSuccessful();
        $refreshedAccessToken = $this->jsonResponse()['access_token'] ?? null;
        self::assertIsString($refreshedAccessToken);
        $refreshedScopes = $this->jwtClaims($refreshedAccessToken)['scope'] ?? null;
        self::assertIsString($refreshedScopes);
        self::assertSame(
            ['appA.users.READ', 'offline_access'],
            explode(' ', $refreshedScopes),
        );
    }

    #[SkipDatabaseRollback]
    public function testConcurrentRefreshTokenReplayIssuesOnlyOneSuccessorPair(): void
    {
        $refreshTokenGrant = static::getContainer()->get('league.oauth2_server.grant.refresh_token');
        self::assertInstanceOf(\App\Oidc\RevocableRefreshTokenGrant::class, $refreshTokenGrant);

        $verifier = str_repeat('r', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid email offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertResponseIsSuccessful();
        $refreshToken = $this->jsonResponse()['refresh_token'] ?? null;
        self::assertIsString($refreshToken);

        $responses = $this->runConcurrentRefreshRequests($refreshToken);
        self::assertSame(
            1,
            count(array_filter($responses, static fn (array $response): bool => $response === ['status' => 200, 'error' => ''])),
            'Concurrent refresh responses: '.json_encode($responses, JSON_THROW_ON_ERROR),
        );
        self::assertSame(1, count(array_filter($responses, static fn (array $response): bool => $response === ['status' => 400, 'error' => 'invalid_grant'])));

        $activeRefreshTokens = $this->entityManager->getConnection()->fetchOne(
            'SELECT COUNT(*) FROM oauth2_refresh_token AS refresh_token INNER JOIN oauth2_access_token AS access_token ON refresh_token.access_token = access_token.identifier WHERE access_token.client = :client AND refresh_token.revoked = FALSE',
            ['client' => 'oidc-test-client'],
        );
        self::assertIsNumeric($activeRefreshTokens);
        self::assertSame(1, (int) $activeRefreshTokens);
    }

    public function testRefreshRevalidatesTheClientsCurrentGrant(): void
    {
        $verifier = str_repeat('q', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid appA.users.READ offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertResponseIsSuccessful();
        $refreshToken = $this->jsonResponse()['refresh_token'] ?? null;
        self::assertIsString($refreshToken);

        $registeredClient = $this->registeredClient('oidc-test-client');
        $registeredClient->setGrants(new Grant('authorization_code'));
        $this->entityManager->flush();

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $refreshToken,
        ]);
        self::assertNotSame(200, $this->client->getResponse()->getStatusCode());
        self::assertArrayNotHasKey('access_token', $this->jsonResponse());
    }

    public function testRefreshRevalidatesDelegatedConsent(): void
    {
        $verifier = str_repeat('k', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid appA.users.READ offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertResponseIsSuccessful();
        $refreshToken = $this->jsonResponse()['refresh_token'] ?? null;
        self::assertIsString($refreshToken);

        $consents = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $consents);
        $consent = $consents->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($consent);
        $this->entityManager->remove($consent);
        $this->entityManager->flush();

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $refreshToken,
        ]);
        self::assertResponseStatusCodeSame(400);
        self::assertSame('invalid_grant', $this->jsonResponse()['error'] ?? null);
    }

    public function testRevocationRequiresClientAuthenticationAndSupportsConfidentialClients(): void
    {
        $this->client->request('POST', '/revoke', ['token' => 'unknown-token']);
        self::assertResponseStatusCodeSame(401);
        self::assertSame('application/json', strtok((string) $this->client->getResponse()->headers->get('Content-Type'), ';'));
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:wrong-secret'),
        ]);
        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials', 'scope' => 'appA.users.READ'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
        self::assertResponseIsSuccessful();
        $accessToken = $this->jsonResponse()['access_token'] ?? null;
        self::assertIsString($accessToken);
        $tokenId = $this->jwtClaims($accessToken)['jti'] ?? null;
        self::assertIsString($tokenId);

        $revocationRequest = ['token' => $accessToken, 'token_type_hint' => 'access_token'];
        $this->client->request('POST', '/revoke', $revocationRequest, [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
        self::assertResponseStatusCodeSame(200);

        $revoked = $this->entityManager->getConnection()->fetchOne(
            'SELECT CASE WHEN revoked THEN 1 ELSE 0 END FROM oauth2_access_token WHERE identifier = :identifier',
            ['identifier' => $tokenId],
        );
        self::assertSame(1, filter_var($revoked, FILTER_VALIDATE_INT));

        $this->client->request('POST', '/revoke', $revocationRequest, [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
        self::assertResponseStatusCodeSame(200);

        $publicClientRequest = ['token' => 'not-a-token', 'client_id' => 'oidc-test-client'];
        $this->client->request('POST', '/revoke', $publicClientRequest);
        self::assertResponseStatusCodeSame(200);
        $this->client->request('POST', '/revoke', $publicClientRequest);
        self::assertResponseStatusCodeSame(200);
    }

    public function testConfidentialClientCannotRevokeAnotherClientsAccessToken(): void
    {
        $verifier = str_repeat('v', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            'oidc-second-client',
            'https://second-client.example.test/callback',
            'OIDC second client',
            scope: 'openid email',
        );

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-second-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://second-client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertResponseIsSuccessful();
        $accessToken = $this->jsonResponse()['access_token'] ?? null;
        self::assertIsString($accessToken);
        $claims = $this->jwtClaims($accessToken);
        self::assertSame('oidc-second-client', $claims['client_id'] ?? null);
        $tokenId = $claims['jti'] ?? null;
        self::assertIsString($tokenId);

        $this->client->request('POST', '/revoke', [
            'token' => $accessToken,
            'token_type_hint' => 'access_token',
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
        self::assertResponseStatusCodeSame(200);

        $revoked = $this->entityManager->getConnection()->fetchOne(
            'SELECT CASE WHEN revoked THEN 1 ELSE 0 END FROM oauth2_access_token WHERE identifier = :identifier',
            ['identifier' => $tokenId],
        );
        self::assertSame(0, filter_var($revoked, FILTER_VALIDATE_INT));
    }

    public function testRevocationLocksOutAClientAfterRepeatedFailedAuthentication(): void
    {
        $this->client->disableReboot();
        $clientId = 'oidc-test-api-client';
        $attackerIp = '2001:db8::'.bin2hex(random_bytes(6));
        $server = [
            'REMOTE_ADDR' => $attackerIp,
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode($clientId.':wrong-secret'),
        ];

        for ($i = 0; $i < 20; ++$i) {
            $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], $server);
            self::assertResponseStatusCodeSame(401);
        }

        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], $server);
        self::assertResponseStatusCodeSame(429);
        self::assertSame('rate_limited', $this->jsonResponse()['error'] ?? null);
        self::assertGreaterThanOrEqual(1, (int) $this->client->getResponse()->headers->get('Retry-After'));

        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], [
            'REMOTE_ADDR' => '2001:db8:1::'.bin2hex(random_bytes(6)),
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode($clientId.':test-only-client-secret'),
        ]);
        self::assertResponseStatusCodeSame(200);
    }

    public function testTokenEndpointLocksOutAClientAfterRepeatedFailedAuthentication(): void
    {
        $this->client->disableReboot();
        $clientId = 'oidc-test-api-client';
        $attackerIp = '2001:db8::'.bin2hex(random_bytes(6));
        $server = [
            'REMOTE_ADDR' => $attackerIp,
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode($clientId.':wrong-secret'),
        ];

        for ($i = 0; $i < 20; ++$i) {
            $this->client->request('POST', '/token', ['grant_type' => 'client_credentials'], [], $server);
            self::assertResponseStatusCodeSame(401);
        }

        $clientFailureLimiter = static::getContainer()->get(\App\Oidc\OAuthClientFailureLimiter::class);
        self::assertInstanceOf(\App\Oidc\OAuthClientFailureLimiter::class, $clientFailureLimiter);
        self::assertNotNull($clientFailureLimiter->blockedRetryAfter($clientId, $attackerIp, 'token'));

        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials'], [], $server);
        self::assertResponseStatusCodeSame(429);
        self::assertSame('rate_limited', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials', 'scope' => 'appA.users.READ'], [], [
            'REMOTE_ADDR' => '2001:db8:1::'.bin2hex(random_bytes(6)),
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
        self::assertResponseIsSuccessful();
    }

    public function testActiveIdpSessionUsesSsoForAnotherRegisteredClient(): void
    {
        $this->authorize(str_repeat('e', 64), bin2hex(random_bytes(16)));

        $authorization = $this->authorize(
            str_repeat('f', 64),
            bin2hex(random_bytes(16)),
            'oidc-second-client',
            'https://second-client.example.test/callback',
            'OIDC second client',
            true,
        );

        self::assertNotSame('', $authorization['code']);
    }

    public function testDisabledAccountCannotCompleteAuthorizationCodeExchange(): void
    {
        $verifier = str_repeat('d', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)));
        $accountId = $this->account->getId();
        self::assertNotNull($accountId);
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $managedAccount = $entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $managedAccount);
        $managedAccount->setWorkflowState(AccountState::Disabled->value);
        $entityManager->flush();
        self::assertFalse($managedAccount->isActive());

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertNotSame(200, $this->client->getResponse()->getStatusCode());
        self::assertArrayNotHasKey('access_token', $this->jsonResponse());
    }

    public function testRevokingConsentRejectsAnOutstandingAuthorizationCode(): void
    {
        $verifier = str_repeat('r', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)), scope: 'openid email offline_access');
        $connection = $this->entityManager->getConnection();
        $codeCount = filter_var($connection->fetchOne(
            'SELECT COUNT(*) FROM oauth2_authorization_code WHERE client = :client AND user_identifier = :subject AND revoked = FALSE',
            ['client' => 'oidc-test-client', 'subject' => $this->account->getSubjectId()],
        ), FILTER_VALIDATE_INT);
        self::assertSame(1, $codeCount);

        $this->client->request('GET', '/account/connected-applications');
        self::assertResponseRedirects('/account/reauthenticate', 303);
        $challenge = $this->client->followRedirect();
        $challengeForm = $challenge->selectButton('Verify and continue')->form([
            'password' => 'an oidc test password',
        ]);
        $this->client->submit($challengeForm);
        self::assertResponseRedirects('/account/connected-applications', 303);

        $crawler = $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        $form = $crawler->selectButton('Revoke application access')->form([
            'current_password' => 'an oidc test password',
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects('/account/connected-applications', 303);

        $revokedCodeCount = filter_var($connection->fetchOne(
            'SELECT COUNT(*) FROM oauth2_authorization_code WHERE client = :client AND user_identifier = :subject AND revoked = TRUE',
            ['client' => 'oidc-test-client', 'subject' => $this->account->getSubjectId()],
        ), FILTER_VALIDATE_INT);
        self::assertSame(1, $revokedCodeCount);

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertSame(400, $this->client->getResponse()->getStatusCode());
        $rejection = $this->jsonResponse();
        self::assertSame('invalid_grant', $rejection['error'] ?? null);
        self::assertArrayNotHasKey('access_token', $rejection);
        self::assertArrayNotHasKey('refresh_token', $rejection);
        self::assertSame(0, filter_var($connection->fetchOne(
            'SELECT COUNT(*) FROM oauth2_access_token WHERE client = :client AND user_identifier = :subject',
            ['client' => 'oidc-test-client', 'subject' => $this->account->getSubjectId()],
        ), FILTER_VALIDATE_INT));
        self::assertSame(0, filter_var($connection->fetchOne(
            'SELECT COUNT(*) FROM oauth2_refresh_token refresh_token INNER JOIN oauth2_access_token access_token ON refresh_token.access_token = access_token.identifier WHERE access_token.client = :client AND access_token.user_identifier = :subject',
            ['client' => 'oidc-test-client', 'subject' => $this->account->getSubjectId()],
        ), FILTER_VALIDATE_INT));
    }

    public function testOAuthAuthorizationAndTokenTransactionsCommitAndRollbackSafely(): void
    {
        $subscriber = static::getContainer()->get(OidcAuthorizationTokenTransactionSubscriber::class);
        self::assertInstanceOf(OidcAuthorizationTokenTransactionSubscriber::class, $subscriber);
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $connection = $this->entityManager->getConnection();
        $initialLevel = $connection->getTransactionNestingLevel();
        $table = 'oidc_transaction_hook_'.bin2hex(random_bytes(6));
        $connection->executeStatement(sprintf('CREATE TEMPORARY TABLE %s (marker VARCHAR(32) NOT NULL)', $table));
        $connection->beginTransaction();
        $outerLevel = $initialLevel + 1;

        try {
            $unrelatedRequest = Request::create('/health');
            $unrelatedRequest->attributes->set('_route', 'health_check');
            $subscriber->beginTransaction(new ControllerEvent(
                $kernel,
                static fn (): Response => new Response(),
                $unrelatedRequest,
                HttpKernelInterface::MAIN_REQUEST,
            ));
            self::assertSame($outerLevel, $connection->getTransactionNestingLevel());
            $subscriber->finishTransaction(new ResponseEvent(
                $kernel,
                $unrelatedRequest,
                HttpKernelInterface::MAIN_REQUEST,
                new Response(),
            ));

            $authorizationRequest = Request::create('/authorize');
            $authorizationRequest->attributes->set('_route', 'oauth2_authorize');
            $subscriber->beginTransaction(new ControllerEvent(
                $kernel,
                static fn (): Response => new Response(),
                $authorizationRequest,
                HttpKernelInterface::MAIN_REQUEST,
            ));
            self::assertSame($outerLevel + 1, $connection->getTransactionNestingLevel());
            $connection->executeStatement('INSERT INTO '.$table.' (marker) VALUES (:marker)', ['marker' => 'redirect']);
            $subscriber->finishTransaction(new ResponseEvent(
                $kernel,
                $authorizationRequest,
                HttpKernelInterface::MAIN_REQUEST,
                new Response('', 303),
            ));
            self::assertSame($outerLevel, $connection->getTransactionNestingLevel());
            self::assertSame(1, filter_var($connection->fetchOne('SELECT COUNT(*) FROM '.$table), FILTER_VALIDATE_INT));

            $tokenRequest = Request::create('/token');
            $tokenRequest->attributes->set('_route', 'oauth2_token');
            $subscriber->beginTransaction(new ControllerEvent(
                $kernel,
                static fn (): Response => new Response(),
                $tokenRequest,
                HttpKernelInterface::MAIN_REQUEST,
            ));
            self::assertSame($outerLevel + 1, $connection->getTransactionNestingLevel());
            $connection->executeStatement('INSERT INTO '.$table.' (marker) VALUES (:marker)', ['marker' => 'bad-response']);
            $subscriber->finishTransaction(new ResponseEvent(
                $kernel,
                $tokenRequest,
                HttpKernelInterface::MAIN_REQUEST,
                new Response('', Response::HTTP_BAD_REQUEST),
            ));
            self::assertSame($outerLevel, $connection->getTransactionNestingLevel());
            self::assertSame(1, filter_var($connection->fetchOne('SELECT COUNT(*) FROM '.$table), FILTER_VALIDATE_INT));

            $tokenSuccessRequest = Request::create('/token');
            $tokenSuccessRequest->attributes->set('_route', 'oauth2_token');
            $subscriber->beginTransaction(new ControllerEvent(
                $kernel,
                static fn (): Response => new Response(),
                $tokenSuccessRequest,
                HttpKernelInterface::MAIN_REQUEST,
            ));
            $connection->executeStatement('INSERT INTO '.$table.' (marker) VALUES (:marker)', ['marker' => 'token-success']);
            $subscriber->finishTransaction(new ResponseEvent(
                $kernel,
                $tokenSuccessRequest,
                HttpKernelInterface::MAIN_REQUEST,
                new Response('', Response::HTTP_OK),
            ));
            self::assertSame($outerLevel, $connection->getTransactionNestingLevel());
            self::assertSame(2, filter_var($connection->fetchOne('SELECT COUNT(*) FROM '.$table), FILTER_VALIDATE_INT));

            $exceptionRequest = Request::create('/authorize');
            $exceptionRequest->attributes->set('_route', 'oauth2_authorize');
            $subscriber->beginTransaction(new ControllerEvent(
                $kernel,
                static fn (): Response => new Response(),
                $exceptionRequest,
                HttpKernelInterface::MAIN_REQUEST,
            ));
            $connection->executeStatement('INSERT INTO '.$table.' (marker) VALUES (:marker)', ['marker' => 'exception']);
            $subscriber->rollBackTransaction(new ExceptionEvent(
                $kernel,
                $exceptionRequest,
                HttpKernelInterface::MAIN_REQUEST,
                new \RuntimeException('Expected transaction rollback.'),
            ));
            self::assertSame($outerLevel, $connection->getTransactionNestingLevel());
            self::assertSame(2, filter_var($connection->fetchOne('SELECT COUNT(*) FROM '.$table), FILTER_VALIDATE_INT));
        } finally {
            while ($connection->getTransactionNestingLevel() > $initialLevel) {
                $connection->rollBack();
            }
            $connection->executeStatement('DROP TABLE IF EXISTS '.$table);
        }
    }

    public function testDisabledAccountCannotRefreshAnExistingSession(): void
    {
        $verifier = str_repeat('g', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid email offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertSame(200, $this->client->getResponse()->getStatusCode());
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['refresh_token'] ?? null);

        $accountId = $this->account->getId();
        self::assertNotNull($accountId);
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $managedAccount = $entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $managedAccount);
        $managedAccount->setWorkflowState(AccountState::Disabled->value);
        $entityManager->flush();

        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $tokens['refresh_token'],
        ]);

        self::assertNotSame(200, $this->client->getResponse()->getStatusCode());
    }

    public function testConfidentialServiceClientReceivesOnlyItsApiScope(): void
    {
        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials', 'scope' => 'appA.users.READ'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);

        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertArrayNotHasKey('id_token', $tokens);

        $claims = $this->jwtClaims($tokens['access_token']);
        self::assertSame($this->canonicalIssuer(), $claims['iss'] ?? null);
        self::assertSame('oidc-test-api-client', $claims['sub'] ?? null);
        self::assertSame('oidc-test-api-client', $claims['client_id'] ?? null);
        self::assertSame('appA.users.READ', $claims['scope'] ?? null);
        self::assertArrayNotHasKey('scopes', $claims);
        $consents = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $consents);
        self::assertNull($consents->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-api-client')));
        self::assertSame('at+jwt', $this->jwtHeader($tokens['access_token'])['typ'] ?? null);
        $audience = $claims['aud'] ?? null;
        self::assertSame([self::API_AUDIENCE], is_array($audience) ? $audience : [$audience]);
        self::assertIsNumeric($claims['exp'] ?? null);
        self::assertIsNumeric($claims['iat'] ?? null);
        self::assertLessThanOrEqual(300.0, (float) $claims['exp'] - (float) $claims['iat']);

        $this->client->request('GET', '/userinfo', [], [], ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token']]);
        self::assertSame(401, $this->client->getResponse()->getStatusCode());
    }

    public function testClientCredentialsRejectsAnApiScopeWithoutItsResourceApplication(): void
    {
        $this->entityManager->remove($this->resourceApplication());
        $this->entityManager->flush();

        $this->requestServiceClientToken();

        $this->assertInvalidScopeTokenResponse();
    }

    public function testClientCredentialsRejectsAnApiScopeForADisabledResourceApplication(): void
    {
        $this->resourceApplication()->setEnabled(false, new \DateTimeImmutable());
        $this->entityManager->flush();

        $this->requestServiceClientToken();

        $this->assertInvalidScopeTokenResponse();
    }

    public function testClientCredentialsRejectsAnApiScopeForAStaleResourceApplication(): void
    {
        $resourceApplication = $this->resourceApplication();
        $resourceApplication->loadCatalogVersion($resourceApplication->getCatalogVersion() + 1, new \DateTimeImmutable());
        $this->entityManager->flush();

        $this->requestServiceClientToken();

        $this->assertInvalidScopeTokenResponse();
    }

    public function testAuthorizationCodeRejectsAnApiScopeForADisabledResourceApplication(): void
    {
        $verifier = str_repeat('a', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)), scope: 'openid appA.users.READ');
        $this->resourceApplication()->setEnabled(false, new \DateTimeImmutable());
        $this->entityManager->flush();

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        $this->assertInvalidScopeTokenResponse();
    }

    public function testRefreshTokenRejectsAnApiScopeForAStaleResourceApplication(): void
    {
        $verifier = str_repeat('b', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid appA.users.READ offline_access',
        );
        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);
        self::assertResponseIsSuccessful();
        $refreshToken = $this->jsonResponse()['refresh_token'] ?? null;
        self::assertIsString($refreshToken);

        $resourceApplication = $this->resourceApplication();
        $resourceApplication->loadCatalogVersion($resourceApplication->getCatalogVersion() + 1, new \DateTimeImmutable());
        $this->entityManager->flush();
        $this->client->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'oidc-test-client',
            'refresh_token' => $refreshToken,
        ]);

        $this->assertInvalidScopeTokenResponse();
    }

    public function testDisablingAScopeInvalidatesAnOutstandingTokenAndPreventsReactivation(): void
    {
        $this->requestServiceClientToken();
        self::assertResponseIsSuccessful();
        $accessToken = $this->jsonResponse()['access_token'] ?? null;
        self::assertIsString($accessToken);
        if ($accessToken === '') {
            self::fail('CIAM returned an empty access token.');
        }

        $jwtConfiguration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText(self::$privateKey),
            InMemory::plainText(self::$publicKey),
        );
        $parsedToken = $jwtConfiguration->parser()->parse($accessToken);
        self::assertInstanceOf(UnencryptedToken::class, $parsedToken);

        $container = static::getContainer();
        $currentValidator = $container->get(OidcAccessTokenStateValidator::class);
        self::assertInstanceOf(OidcAccessTokenStateValidator::class, $currentValidator);
        self::assertNotNull($currentValidator->validate($parsedToken));

        $catalog = $this->scopeCatalogWithReadEnabled(version: 2, enabled: false);

        $snapshotRepository = $container->get(ScopePolicySnapshotRepository::class);
        $clock = $container->get(ClockInterface::class);
        $tokenManager = $container->get(AccessTokenManagerInterface::class);
        $clientRepository = $container->get(RegisteredOidcClientRepository::class);
        $accountRepository = $container->get(LocalAccountRepository::class);
        $consentRepository = $container->get(OidcConsentGrantRepository::class);
        $resourceRepository = $container->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ScopePolicySnapshotRepository::class, $snapshotRepository);
        self::assertInstanceOf(ClockInterface::class, $clock);
        self::assertInstanceOf(AccessTokenManagerInterface::class, $tokenManager);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);
        self::assertInstanceOf(LocalAccountRepository::class, $accountRepository);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $consentRepository);
        self::assertInstanceOf(ResourceApplicationRepository::class, $resourceRepository);

        $synchronizer = new ScopePolicySnapshotSyncService(
            entityManager: $this->entityManager,
            snapshots: $snapshotRepository,
            clock: $clock,
            catalog: $catalog,
        );
        $synchronizer->synchronize();
        $this->entityManager->flush();
        $disabledRegistry = new CiamScopeRegistry(
            catalog: $catalog,
            identityPublicBaseUrl: $this->canonicalIssuer(),
            scopePolicySnapshotSync: $synchronizer,
        );
        $disabledValidator = new OidcAccessTokenStateValidator(
            tokens: $tokenManager,
            entityManager: $this->entityManager,
            clients: $clientRepository,
            accounts: $accountRepository,
            consentGrants: $consentRepository,
            resourceApplications: $resourceRepository,
            scopeRegistry: $disabledRegistry,
            clock: $clock,
            identityPublicBaseUrl: $this->canonicalIssuer(),
        );
        self::assertNull($disabledValidator->validate($parsedToken));

        $catalog = $this->scopeCatalogWithReadEnabled(version: 3, enabled: true);
        $reuse = new ScopePolicySnapshotSyncService(
            entityManager: $this->entityManager,
            snapshots: $snapshotRepository,
            clock: $clock,
            catalog: $catalog,
        );

        try {
            $reuse->synchronize();
            self::fail('A scope with an outstanding token was re-enabled under its retired ID.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('cannot be reused', $exception->getMessage());
        }
    }

    public function testConfidentialServiceClientRejectsBodySecretAndConflictingAuthenticationMethods(): void
    {
        $this->client->request('POST', '/token', [
            'grant_type' => 'client_credentials',
            'client_id' => 'oidc-test-api-client',
            'client_secret' => 'test-only-client-secret',
            'scope' => 'appA.users.READ',
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/token', [
            'grant_type' => 'client_credentials',
            'client_id' => 'oidc-test-api-client',
            'client_secret' => 'test-only-client-secret',
            'scope' => 'appA.users.READ',
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);

        $this->client->request('POST', '/token', [
            'grant_type' => 'client_credentials',
            'client_id' => 'oidc-test-api-client',
            'scope' => 'appA.users.READ',
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-client:test-only-client-secret'),
        ]);

        self::assertResponseStatusCodeSame(401);
        self::assertSame('invalid_client', $this->jsonResponse()['error'] ?? null);
    }

    public function testUserInfoRejectsRequestsWithoutBearerToken(): void
    {
        $this->client->request('GET', '/userinfo');

        self::assertResponseStatusCodeSame(401);
        self::assertSame('Bearer', $this->client->getResponse()->headers->get('WWW-Authenticate'));
    }

    public function testOidcCorsAllowsConfiguredOriginsWithoutCredentialedRequests(): void
    {
        $this->client->request('OPTIONS', '/token', [], [], [
            'HTTP_ORIGIN' => 'https://client.example.test',
            'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'POST',
            'HTTP_ACCESS_CONTROL_REQUEST_HEADERS' => 'authorization, content-type',
        ]);

        self::assertResponseStatusCodeSame(204);
        self::assertSame('https://client.example.test', $this->client->getResponse()->headers->get('Access-Control-Allow-Origin'));
        self::assertSame('POST', $this->client->getResponse()->headers->get('Access-Control-Allow-Methods'));
        self::assertNull($this->client->getResponse()->headers->get('Access-Control-Allow-Credentials'));

        $this->client->request('OPTIONS', '/token', [], [], [
            'HTTP_ORIGIN' => 'https://untrusted.example.test',
            'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'POST',
        ]);
        self::assertSame(405, $this->client->getResponse()->getStatusCode());
        self::assertNull($this->client->getResponse()->headers->get('Access-Control-Allow-Origin'));

        $this->client->request('GET', '/.well-known/jwks.json', [], [], [
            'HTTP_ORIGIN' => 'https://untrusted.example.test',
        ]);
        self::assertResponseIsSuccessful();
        self::assertNull($this->client->getResponse()->headers->get('Access-Control-Allow-Origin'));
    }

    public function testDiscoveryMetadataAllowsPublicCrossOriginReads(): void
    {
        $this->client->request('GET', '/.well-known/openid-configuration', [], [], [
            'HTTP_ORIGIN' => 'https://untrusted.example.test',
        ]);

        self::assertResponseIsSuccessful();
        self::assertSame('*', $this->client->getResponse()->headers->get('Access-Control-Allow-Origin'));
        self::assertNull($this->client->getResponse()->headers->get('Access-Control-Allow-Credentials'));
    }

    /**
     * @param non-empty-string $redirectUri
     *
     * @return array{code: string, state: string}
     */
    private function authorize(
        string $verifier,
        string $nonce,
        string $clientId = 'oidc-test-client',
        string $redirectUri = 'https://client.example.test/callback',
        string $clientName = 'OIDC test client',
        bool $expectSso = false,
        ?string $scope = 'openid email',
        ?string $prompt = null,
        ?string $accessType = null,
    ): array {
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $query = [
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => $scope,
            'state' => bin2hex(random_bytes(16)),
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ];
        if ($scope === null) {
            unset($query['scope']);
        }
        if ($prompt !== null) {
            $query['prompt'] = $prompt;
        }
        if ($accessType !== null) {
            $query['access_type'] = $accessType;
        }
        $this->client->request('GET', '/authorize?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986));
        self::assertResponseRedirects();

        $requiresLogin = str_starts_with((string) $this->client->getResponse()->headers->get('Location'), '/signin');
        if ($expectSso) {
            self::assertFalse($requiresLogin);
        }
        if ($requiresLogin) {
            $crawler = $this->client->followRedirect();
            $form = $crawler->filter('form')->form([
                'email' => 'oidc-user@example.test',
                'password' => 'an oidc test password',
            ]);
            $this->client->submit($form);
            self::assertResponseRedirects();

            $this->client->followRedirect();
            self::assertResponseRedirects();
        }
        $consent = $this->client->followRedirect();
        self::assertSelectorTextSame('h1', 'Review access request');
        self::assertSelectorTextContains('main', $clientName);
        self::assertSelectorExists('input[name="_token"]');
        $requestedScopes = $scope === null
            ? static::getContainer()->getParameter('league.oauth2_server.scopes.default')
            : explode(' ', $scope);
        self::assertIsArray($requestedScopes);
        if ($accessType === 'offline' || in_array('offline_access', $requestedScopes, true)) {
            self::assertSelectorTextContains('ul', 'offline_access');
        }

        $this->client->submit($consent->selectButton('Approve access')->form());
        self::assertResponseRedirects();
        $this->client->followRedirect();
        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertStringStartsWith($redirectUri, $location);
        $queryString = parse_url($location, PHP_URL_QUERY);
        self::assertIsString($queryString);
        parse_str($queryString, $parameters);
        $code = $parameters['code'] ?? null;
        $state = $parameters['state'] ?? null;
        self::assertIsString($code);
        self::assertIsString($state);
        self::assertSame($query['state'], $state);

        return ['code' => $code, 'state' => $state];
    }

    private function resetLimiter(string $serviceId, string $key): void
    {
        $limiter = static::getContainer()->get($serviceId);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($key)->reset();
    }

    private function requestConsentPage(
        string $clientId = 'oidc-test-client',
        string $redirectUri = 'https://client.example.test/callback',
        string $scope = 'openid email',
        ?string $prompt = null,
        ?string $accessType = null,
    ): Crawler {
        $this->client->request('GET', $this->authorizationUrl($clientId, $redirectUri, $scope, $prompt, $accessType));
        self::assertResponseRedirects();

        $location = $this->client->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertStringStartsWith('/oidc/consent/', $location);

        return $this->client->followRedirect();
    }

    private function approveConsent(Crawler $consent): void
    {
        $this->client->submit($consent->selectButton('Approve access')->form());
        self::assertResponseRedirects();
        $this->client->followRedirect();
        self::assertResponseRedirects();
    }

    private function authorizationUrl(
        string $clientId = 'oidc-test-client',
        string $redirectUri = 'https://client.example.test/callback',
        string $scope = 'openid email',
        ?string $prompt = null,
        ?string $accessType = null,
    ): string {
        $verifier = bin2hex(random_bytes(32));
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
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
        if ($prompt !== null) {
            $query['prompt'] = $prompt;
        }
        if ($accessType !== null) {
            $query['access_type'] = $accessType;
        }

        return '/authorize?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    private function registeredClient(string $clientId): RegisteredOidcClient
    {
        $client = $this->entityManager->find(RegisteredOidcClient::class, $clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $client);

        return $client;
    }

    /**
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function scopeCatalogWithReadEnabled(int $version, bool $enabled): array
    {
        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog
         */
        $catalog = static::getContainer()->getParameter('app.oidc.scope_registry');
        $catalog['version'] = $version;
        $application = $catalog['applications']['app_a'];
        $scope = $application['scopes']['appA.users.READ'];
        $scope['enabled'] = $enabled;
        $application['scopes']['appA.users.READ'] = $scope;
        $catalog['applications']['app_a'] = $application;

        return $catalog;
    }

    private function resourceApplication(): ResourceApplication
    {
        $resourceApplication = $this->entityManager->find(ResourceApplication::class, 'app_a');
        self::assertInstanceOf(ResourceApplication::class, $resourceApplication);

        return $resourceApplication;
    }

    private function requestServiceClientToken(): void
    {
        $this->client->request('POST', '/token', [
            'grant_type' => 'client_credentials',
            'scope' => 'appA.users.READ',
        ], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);
    }

    private function assertInvalidScopeTokenResponse(): void
    {
        self::assertResponseStatusCodeSame(400);
        $response = $this->jsonResponse();
        self::assertSame('invalid_scope', $response['error'] ?? null);
        self::assertArrayNotHasKey('access_token', $response);
    }

    private function signIn(): void
    {
        $this->client->request('GET', '/account/profile');
        self::assertResponseRedirects();
        $crawler = $this->client->followRedirect();
        $form = $crawler->filter('form')->form([
            'email' => 'oidc-user@example.test',
            'password' => 'an oidc test password',
        ]);
        $this->client->submit($form);
        self::assertResponseRedirects();
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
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
        $payload = base64_decode(
            strtr($segments[1], '-_', '+/').str_repeat('=', (4 - strlen($segments[1]) % 4) % 4),
            true,
        );
        self::assertIsString($payload);
        $claims = json_decode($payload, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($claims);

        /* @var array<string, mixed> $claims */
        return $claims;
    }

    /** @return array<string, mixed> */
    private function jwtHeader(string $jwt): array
    {
        $segments = explode('.', $jwt);
        self::assertCount(3, $segments);
        $header = base64_decode(
            strtr($segments[0], '-_', '+/').str_repeat('=', (4 - strlen($segments[0]) % 4) % 4),
            true,
        );
        self::assertIsString($header);
        $data = json_decode($header, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        /* @var array<string, mixed> $data */
        return $data;
    }

    private function assertSignatureValid(string $jwt): void
    {
        if ($jwt === '') {
            self::fail('The provider returned an empty JWT.');
        }
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText(self::$privateKey),
            InMemory::plainText(self::$publicKey),
        );
        $token = $configuration->parser()->parse($jwt);

        self::assertTrue($configuration->validator()->validate(
            $token,
            new SignedWith($configuration->signer(), $configuration->verificationKey()),
        ));
    }

    /** @param array<string, mixed> $jwks */
    private function consumerAcceptsAccessToken(
        string $jwt,
        array $jwks,
        \DateTimeImmutable $validationTime,
        ?string $issuer = null,
        string $audience = self::API_AUDIENCE,
        string $requiredScope = 'appA.users.READ',
    ): bool {
        $issuer ??= $this->canonicalIssuer();
        if ($jwt === '' || $issuer === '' || $audience === '') {
            return false;
        }

        $header = $this->jwtHeader($jwt);
        if (($header['typ'] ?? null) !== 'at+jwt') {
            return false;
        }
        $keyId = $header['kid'] ?? null;
        if (!is_string($keyId)) {
            return false;
        }

        $publicKey = $this->jwksPublicKeyForKid($jwks, $keyId);
        if ($publicKey === null) {
            return false;
        }

        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText($publicKey),
            InMemory::plainText($publicKey),
        );
        $token = $configuration->parser()->parse($jwt);
        if (!$token instanceof UnencryptedToken) {
            return false;
        }

        $clock = new class($validationTime) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $time)
            {
            }

            public function now(): \DateTimeImmutable
            {
                return $this->time;
            }
        };

        if (!$configuration->validator()->validate(
            $token,
            new SignedWith($configuration->signer(), $configuration->verificationKey()),
            new IssuedBy($issuer),
            new PermittedFor($audience),
            new PermissiveValidAt($clock),
        )) {
            return false;
        }

        $clientId = $token->claims()->get('client_id', null);
        if ($clientId !== 'oidc-test-client') {
            return false;
        }

        $scopes = $token->claims()->get('scope', null);
        if (!is_string($scopes) || array_key_exists('scopes', $token->claims()->all())) {
            return false;
        }

        $scopeIdentifiers = explode(' ', $scopes);
        if ($scopeIdentifiers === [''] || count(array_unique($scopeIdentifiers, SORT_STRING)) !== count($scopeIdentifiers)) {
            return false;
        }

        $expectedAudiences = [];
        foreach ($scopeIdentifiers as $scopeIdentifier) {
            $resourceAudience = match ($scopeIdentifier) {
                'appA.users.ALL', 'appA.users.READ', 'appA.users.CREATE' => self::API_AUDIENCE,
                'appB.orders.READ' => 'https://api.app-b.example',
                default => null,
            };
            if ($resourceAudience !== null) {
                $expectedAudiences[] = $resourceAudience;
            }
        }
        if (in_array('openid', $scopeIdentifiers, true)) {
            $expectedAudiences[] = $this->canonicalIssuer().'/userinfo';
        }
        $expectedAudiences = array_values(array_unique($expectedAudiences));
        $actualAudience = $token->claims()->get('aud', null);
        $actualAudiences = is_string($actualAudience) ? [$actualAudience] : $actualAudience;
        if (!is_array($actualAudiences) || !array_is_list($actualAudiences)) {
            return false;
        }
        sort($expectedAudiences, SORT_STRING);
        sort($actualAudiences, SORT_STRING);
        if ($actualAudiences !== $expectedAudiences || in_array($clientId, $actualAudiences, true)) {
            return false;
        }

        return in_array($requiredScope, $scopeIdentifiers, true);
    }

    /**
     * @param array<string, mixed> $jwks
     *
     * @return non-empty-string|null
     */
    private function jwksPublicKeyForKid(array $jwks, string $keyId): ?string
    {
        $keys = $jwks['keys'] ?? null;
        if (!is_array($keys)) {
            return null;
        }

        foreach ($keys as $key) {
            if (!is_array($key) || ($key['kid'] ?? null) !== $keyId || ($key['kty'] ?? null) !== 'RSA') {
                continue;
            }

            $modulus = $key['n'] ?? null;
            $exponent = $key['e'] ?? null;
            if (!is_string($modulus) || !is_string($exponent)) {
                return null;
            }

            return $this->rsaJwkToPem($modulus, $exponent);
        }

        return null;
    }

    /** @return non-empty-string|null */
    private function rsaJwkToPem(string $encodedModulus, string $encodedExponent): ?string
    {
        $modulus = $this->decodeBase64Url($encodedModulus);
        $exponent = $this->decodeBase64Url($encodedExponent);
        if ($modulus === null || $modulus === '' || $exponent === null || $exponent === '') {
            return null;
        }

        $rsaPublicKey = $this->derElement(0x30, $this->derInteger($modulus).$this->derInteger($exponent));
        $algorithmIdentifier = "\x30\x0D\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01\x05\x00";
        $subjectPublicKeyInfo = $this->derElement(
            0x30,
            $algorithmIdentifier.$this->derElement(0x03, "\x00".$rsaPublicKey),
        );

        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($subjectPublicKeyInfo), 64)."-----END PUBLIC KEY-----\n";
    }

    private function decodeBase64Url(string $encoded): ?string
    {
        $decoded = base64_decode(
            strtr($encoded, '-_', '+/').str_repeat('=', (4 - strlen($encoded) % 4) % 4),
            true,
        );

        return is_string($decoded) ? $decoded : null;
    }

    private function derInteger(string $integer): string
    {
        $integer = ltrim($integer, "\x00");
        if ($integer === '') {
            $integer = "\x00";
        } elseif ((ord($integer[0]) & 0x80) !== 0) {
            $integer = "\x00".$integer;
        }

        return $this->derElement(0x02, $integer);
    }

    private function derElement(int $tag, string $value): string
    {
        $length = strlen($value);
        if ($length < 0x80) {
            $encodedLength = chr($length);
        } else {
            $lengthBytes = ltrim(pack('N', $length), "\x00");
            $encodedLength = pack('C', 0x80 + strlen($lengthBytes)).$lengthBytes;
        }

        return pack('C', $tag).$encodedLength.$value;
    }

    /**
     * @param non-empty-string $keyId
     * @param non-empty-string $issuer
     * @param non-empty-string $audience
     * @param list<string>     $scopes
     */
    private function createSignedTestAccessToken(
        string $keyId,
        string $issuer,
        string $audience,
        \DateTimeImmutable $issuedAt,
        array $scopes = ['appA.users.READ'],
    ): string {
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText(self::$privateKey),
            InMemory::plainText(self::$publicKey),
        );
        $token = $configuration->builder()
            ->withHeader('typ', 'at+jwt')
            ->issuedBy($issuer)
            ->relatedTo('test-user-subject')
            ->permittedFor($audience)
            ->identifiedBy('test-access-token-id')
            ->issuedAt($issuedAt)
            ->canOnlyBeUsedAfter($issuedAt)
            ->expiresAt($issuedAt->modify('+5 minutes'))
            ->withHeader('kid', $keyId)
            ->withClaim('client_id', 'test-client-id')
            ->withClaim('scope', implode(' ', $scopes))
            ->getToken($configuration->signer(), $configuration->signingKey());

        return $token->toString();
    }

    /** @param array<string, mixed> $jwks
     * @return list<string>
     */
    private function jwksKeyIds(array $jwks): array
    {
        $keys = $jwks['keys'] ?? null;
        self::assertIsArray($keys);
        $keyIds = [];
        foreach ($keys as $key) {
            self::assertIsArray($key);
            $keyId = $key['kid'] ?? null;
            self::assertIsString($keyId);
            $keyIds[] = $keyId;
        }

        return $keyIds;
    }

    private static function setTestEnvironmentVariable(string $name, string $value): void
    {
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv($name.'='.$value);
    }

    /**
     * @return list<array{status: int, error: string}>
     */
    private function runConcurrentRefreshRequests(string $refreshToken): array
    {
        $root = dirname(__DIR__, 3);
        $databaseUrl = $_SERVER['DATABASE_URL'] ?? $_ENV['DATABASE_URL'] ?? getenv('DATABASE_URL');
        self::assertIsString($databaseUrl);

        $directory = sys_get_temp_dir().'/ciam-refresh-race-'.bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        $filesystem->mkdir($directory);
        $startFile = $directory.'/start';
        $workers = [];
        $workerEnvironmentValue = static function (string $name): string {
            $value = $_SERVER[$name] ?? $_ENV[$name] ?? getenv($name);
            if ($value === false) {
                return '';
            }

            self::assertIsString($value);

            return $value;
        };

        try {
            for ($workerId = 0; $workerId < 2; ++$workerId) {
                $workerScript = <<<'PHP'
require getenv('CIAM_TEST_PROJECT_ROOT').'/tests/bootstrap.php';
$readyFile = getenv('CIAM_TEST_READY_FILE');
$startFile = getenv('CIAM_TEST_START_FILE');
$refreshToken = getenv('CIAM_TEST_REFRESH_TOKEN');
if (!is_string($readyFile) || !is_string($startFile) || !is_string($refreshToken)) {
    exit(4);
}
file_put_contents($readyFile, 'ready', LOCK_EX);
$deadline = microtime(true) + 20;
while (!is_file($startFile) && microtime(true) < $deadline) {
    usleep(1000);
}
if (!is_file($startFile)) {
    exit(3);
}
$kernel = new \App\Kernel('test', true);
$kernel->boot();
$request = \Symfony\Component\HttpFoundation\Request::create('/token', 'POST', [
    'grant_type' => 'refresh_token',
    'client_id' => 'oidc-test-client',
    'refresh_token' => $refreshToken,
], server: [
    'HTTP_HOST' => 'identity.example.test',
    'REMOTE_ADDR' => '198.51.100.250',
]);
$response = $kernel->handle($request);
$payload = json_decode((string) $response->getContent(), true);
echo $response->getStatusCode().':'.(is_array($payload) && is_string($payload['error'] ?? null) ? $payload['error'] : '');
$kernel->terminate($request, $response);
$kernel->shutdown();
PHP;
                $environment = [
                    'APP_ENV' => 'test',
                    'APP_DEBUG' => '1',
                    'DATABASE_URL' => $databaseUrl,
                    'CIAM_TEST_PROJECT_ROOT' => $root,
                    'CIAM_TEST_READY_FILE' => $directory.'/ready-'.$workerId,
                    'CIAM_TEST_START_FILE' => $startFile,
                    'CIAM_TEST_REFRESH_TOKEN' => $refreshToken,
                    'OAUTH_PRIVATE_KEY' => self::$privateKey,
                    'OAUTH_PUBLIC_KEY' => self::$publicKey,
                    'OAUTH_PASSPHRASE' => '',
                    'OAUTH_ENCRYPTION_KEY' => $workerEnvironmentValue('OAUTH_ENCRYPTION_KEY'),
                    'OIDC_PREVIOUS_PUBLIC_KEYS' => $workerEnvironmentValue('OIDC_PREVIOUS_PUBLIC_KEYS'),
                    'OIDC_CORS_ORIGINS' => $workerEnvironmentValue('OIDC_CORS_ORIGINS'),
                ];
                $worker = new Process([PHP_BINARY, '-r', $workerScript], $root, $environment);
                $worker->setTimeout(30);
                $worker->start();
                $workers[] = $worker;
            }

            $deadline = microtime(true) + 15;
            do {
                $allWorkersReady = is_file($directory.'/ready-0') && is_file($directory.'/ready-1');
                if (!$allWorkersReady) {
                    usleep(10_000);
                }
            } while (!$allWorkersReady && microtime(true) < $deadline);

            self::assertTrue($allWorkersReady, 'Both refresh requests must be waiting at the start barrier.');
            self::assertNotFalse(file_put_contents($startFile, 'go', LOCK_EX));

            $responses = [];
            foreach ($workers as $worker) {
                $worker->wait();
                self::assertSame(0, $worker->getExitCode(), 'A concurrent refresh request worker failed.');
                $result = explode(':', trim($worker->getOutput()), 2);
                self::assertCount(2, $result);
                self::assertIsNumeric($result[0]);
                $responses[] = ['status' => (int) $result[0], 'error' => $result[1]];
            }

            return $responses;
        } finally {
            @file_put_contents($startFile, 'go', LOCK_EX);
            foreach ($workers as $worker) {
                if ($worker->isRunning()) {
                    $worker->stop();
                }
            }
            $filesystem->remove($directory);
        }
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

    private function replaceJwtClaim(string $jwt, string $claim, mixed $value): string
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
        $claims[$claim] = $value;
        $newClaims = $this->encodeBase64Url(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $signingInput = $segments[0].'.'.$newClaims;
        $signature = (new Sha256())->sign($signingInput, InMemory::plainText(self::$privateKey));

        return $signingInput.'.'.$this->encodeBase64Url($signature);
    }

    private function encodeBase64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
