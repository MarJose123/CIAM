<?php

declare(strict_types=1);

namespace App\Tests\Functional\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use App\Identity\AccountState;
use App\Identity\SecretCipher;
use App\Oidc\OidcConsentGrantService;
use App\Repository\OidcConsentGrantRepository;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermissiveValidAt;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class OidcProviderTest extends WebTestCase
{
    private const API_AUDIENCE = 'urn:centralized-identity:api';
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
        self::setTestEnvironmentVariable('OIDC_API_AUDIENCE', self::API_AUDIENCE);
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

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $container = static::getContainer();
        $entityManager = $container->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;

        $this->account = new LocalAccount('oidc-user@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $this->account);
        $this->account->setRegistrationNames('Ada', 'Lovelace');
        $this->account->setWorkflowState(AccountState::Active->value);
        $passwordHasher = $container->get(UserPasswordHasherInterface::class);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $passwordHasher);
        $this->account->setPasswordHash($passwordHasher->hashPassword($this->account, 'an oidc test password'));

        $client = new RegisteredOidcClient(name: 'OIDC test client', identifier: 'oidc-test-client', secret: null);
        $client->setRedirectUris(new RedirectUri('https://client.example.test/callback'));
        $client->setGrants(new Grant('authorization_code'), new Grant('refresh_token'));
        $client->setScopes(new Scope('openid'), new Scope('profile'), new Scope('email'), new Scope('api:read'), new Scope('offline_access'));
        $client->setActive(true);

        $secondClient = new RegisteredOidcClient(
            name: 'OIDC second client',
            identifier: 'oidc-second-client',
            secret: null,
        );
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
        $serviceClient->setGrants(new Grant('client_credentials'));
        $serviceClient->setScopes(new Scope('api:read'));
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
        $this->client->request('GET', '/.well-known/openid-configuration');

        self::assertResponseIsSuccessful();
        $metadata = $this->jsonResponse();
        self::assertSame('http://localhost', $metadata['issuer'] ?? null);
        self::assertSame(['code'], $metadata['response_types_supported'] ?? null);
        self::assertSame(['S256'], $metadata['code_challenge_methods_supported'] ?? null);
        $supportedScopes = $metadata['scopes_supported'] ?? null;
        $supportedClaims = $metadata['claims_supported'] ?? null;
        self::assertIsArray($supportedScopes);
        self::assertIsArray($supportedClaims);
        $configuredScopes = static::getContainer()->getParameter('app.oidc.available_scopes');
        self::assertIsArray($configuredScopes);
        self::assertSame($configuredScopes, $supportedScopes);
        self::assertContains('offline_access', $supportedScopes);
        self::assertContains('name', $supportedClaims);
        self::assertSame('http://localhost/userinfo', $metadata['userinfo_endpoint'] ?? null);
        self::assertSame('http://localhost/revoke', $metadata['revocation_endpoint'] ?? null);
        self::assertSame('http://localhost/.well-known/jwks.json', $metadata['jwks_uri'] ?? null);

        $this->client->request('GET', '/.well-known/jwks.json');

        self::assertResponseIsSuccessful();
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

    public function testAuthorizationCodePkceConsentAndUserInfoJourney(): void
    {
        $verifier = str_repeat('a', 64);
        $nonce = bin2hex(random_bytes(16));
        $authorization = $this->authorize($verifier, $nonce, scope: 'openid,email,offline_access');

        $this->client->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => 'oidc-test-client',
            'code' => $authorization['code'],
            'redirect_uri' => 'https://client.example.test/callback',
            'code_verifier' => $verifier,
        ]);

        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['id_token'] ?? null);
        self::assertIsString($tokens['refresh_token'] ?? null);

        $accessTokenClaims = $this->jwtClaims($tokens['access_token']);
        $idTokenClaims = $this->jwtClaims($tokens['id_token']);
        $this->assertSignatureValid($tokens['access_token']);
        $this->assertSignatureValid($tokens['id_token']);
        self::assertSame('http://localhost', $accessTokenClaims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $accessTokenClaims['sub'] ?? null);
        $accessAudience = $accessTokenClaims['aud'] ?? null;
        self::assertContains('urn:centralized-identity:api', is_array($accessAudience) ? $accessAudience : [$accessAudience]);
        self::assertContains('oidc-test-client', is_array($accessAudience) ? $accessAudience : [$accessAudience]);
        self::assertSame('http://localhost', $idTokenClaims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $idTokenClaims['sub'] ?? null);
        self::assertArrayNotHasKey('email', $idTokenClaims);
        self::assertArrayNotHasKey('name', $idTokenClaims);
        self::assertSame($nonce, $idTokenClaims['nonce'] ?? null);
        self::assertSame('oidc-test-client', $idTokenClaims['azp'] ?? null);
        $issuedAt = $idTokenClaims['iat'] ?? null;
        $expiresAt = $idTokenClaims['exp'] ?? null;
        self::assertIsNumeric($issuedAt);
        self::assertIsNumeric($expiresAt);
        self::assertLessThanOrEqual(time() + 1, (int) $issuedAt);
        self::assertGreaterThan((int) $issuedAt, (int) $expiresAt);
        self::assertLessThanOrEqual(300, (int) $expiresAt - (int) $issuedAt);
        $audience = $idTokenClaims['aud'] ?? null;
        self::assertContains('oidc-test-client', is_array($audience) ? $audience : [$audience]);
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

    public function testProfileScopeReturnsDisplayNameInIdTokenAndUserInfo(): void
    {
        $verifier = str_repeat('p', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid,profile',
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

        $this->client->request('GET', '/userinfo', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$accessToken,
        ]);

        self::assertResponseIsSuccessful();
        $userInfo = $this->jsonResponse();
        self::assertSame('Ada Lovelace', $userInfo['name'] ?? null);
        self::assertArrayNotHasKey('email', $userInfo);
    }

    public function testApiConsumerValidatesAuthorizationCodeAccessTokenFromJwks(): void
    {
        $verifier = str_repeat('h', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid,email,api:read',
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
        self::assertSame('http://localhost', $claims['iss'] ?? null);
        self::assertSame($this->account->getSubjectId(), $claims['sub'] ?? null);
        self::assertContains(self::API_AUDIENCE, (array) ($claims['aud'] ?? []));
        self::assertIsArray($claims['scopes'] ?? null);
        self::assertContains('api:read', $claims['scopes']);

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
            $this->createSignedTestAccessToken('unknown-key-id', 'http://localhost', self::API_AUDIENCE, $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, 'https://wrong-issuer.example.test', self::API_AUDIENCE, $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, 'http://localhost', 'urn:wrong:api', $now),
            $jwks,
            $now,
        ));
        self::assertFalse($this->consumerAcceptsAccessToken(
            $this->createSignedTestAccessToken($keyId, 'http://localhost', self::API_AUDIENCE, $now, ['api:write']),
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
            'scope' => 'openid,email',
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
        self::assertSelectorTextContains('h1', 'Continue to OIDC test client');
        self::assertSelectorExists('[data-slot="card"][role="region"][aria-labelledby="page-title"]');
        self::assertSelectorExists('[data-slot="alert"][role="status"] [data-slot="alert-title"]');
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Review before granting access');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'Cancel if you do not recognize this application');
        self::assertSelectorExists('ul[aria-labelledby="requested-access-title"] li');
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

        $consent = $this->requestConsentPage(scope: 'openid,email,api:read');
        self::assertSelectorTextContains('ul', 'api:read');
        $this->approveConsent($consent);

        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);
        $grant = $repository->findForAccountAndClient($this->account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($grant);
        self::assertSame(['openid', 'email', 'api:read'], $grant->getScopes());
        self::assertGreaterThanOrEqual($grant->getCreatedAt(), $grant->getUpdatedAt());
    }

    public function testRepeatedConsentScopeMergesRemainPersisted(): void
    {
        $service = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $service);

        self::assertTrue($service->grantScopes($this->account, 'oidc-test-client', ['openid', 'email']));
        self::assertTrue($service->grantScopes($this->account, 'oidc-test-client', ['email', 'api:read']));
        self::assertTrue($service->grantScopes($this->account, 'oidc-test-client', ['api:read']));

        $accountId = $this->account->getId();
        self::assertNotNull($accountId);
        $this->entityManager->clear();
        $account = $this->entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $account);

        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);
        $grant = $repository->findForAccountAndClient($account, $this->registeredClient('oidc-test-client'));
        self::assertNotNull($grant);
        self::assertSame(['openid', 'email', 'api:read'], $grant->getScopes());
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
        self::assertTrue($grantService->hasGrantedScopes($this->account, $registeredClient, ['openid']));
        self::assertFalse($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['openid']));
        self::assertTrue($grantService->grantScopes($otherAccount, 'oidc-test-client', ['profile']));
        self::assertTrue($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['profile']));
        self::assertFalse($grantService->hasGrantedScopes($otherAccount, $registeredClient, ['openid']));
        self::assertTrue($grantService->hasGrantedScopes($this->account, $registeredClient, ['openid']));

        $secondClientConsent = $this->requestConsentPage(
            clientId: 'oidc-second-client',
            redirectUri: 'https://second-client.example.test/callback',
        );
        self::assertSelectorTextContains('h1', 'Continue to OIDC second client');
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

    public function testAuthorizationEndpointAcceptsCommaDelimitedScopes(): void
    {
        $verifier = str_repeat('s', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid, profile,offline_access',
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
        $scopes = $this->jwtClaims($tokens['access_token'])['scopes'] ?? null;
        self::assertIsArray($scopes);
        self::assertContains('openid', $scopes);
        self::assertContains('profile', $scopes);
        self::assertContains('offline_access', $scopes);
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
        $scopes = $this->jwtClaims($tokens['access_token'])['scopes'] ?? null;
        self::assertIsArray($scopes);
        $defaultScopes = static::getContainer()->getParameter('league.oauth2_server.scopes.default');
        self::assertIsArray($defaultScopes);
        self::assertSame($defaultScopes, $scopes);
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

    public function testAuthorizationEndpointRejectsLegacySpaceDelimitedScopes(): void
    {
        $this->signIn();
        $this->client->request('GET', $this->authorizationUrl(scope: 'openid profile offline_access', accessType: 'offline'));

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

        foreach (['openid,api:write', 'openid,unknown:scope', 'openid,,email', 'openid,', ',openid'] as $scope) {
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
        $url = $this->authorizationUrl(scope: 'openid,api:write');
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

        self::assertSelectorTextContains('h1', 'Continue to OIDC test client');
        self::assertSelectorExists('input[name="_token"]');
    }

    public function testAuthorizationCodeDoesNotReturnRefreshTokenWithoutOfflineAccess(): void
    {
        $verifier = str_repeat('r', 64);
        $authorization = $this->authorize($verifier, bin2hex(random_bytes(16)), scope: 'openid,email');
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
            scope: 'openid,email,api:read',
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
        self::assertIsArray($claims['scopes'] ?? null);
        self::assertContains('offline_access', $claims['scopes']);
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

        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials', 'scope' => 'api:read'], [], [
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

        $accessTokenRepository = static::getContainer()->get(AccessTokenRepositoryInterface::class);
        self::assertInstanceOf(AccessTokenRepositoryInterface::class, $accessTokenRepository);
        self::assertTrue($accessTokenRepository->isAccessTokenRevoked($tokenId));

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

    public function testDisabledAccountCannotRefreshAnExistingSession(): void
    {
        $verifier = str_repeat('g', 64);
        $authorization = $this->authorize(
            $verifier,
            bin2hex(random_bytes(16)),
            scope: 'openid,email,offline_access',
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
        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials', 'scope' => 'api:read'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode('oidc-test-api-client:test-only-client-secret'),
        ]);

        self::assertSame(200, $this->client->getResponse()->getStatusCode(), (string) $this->client->getResponse()->getContent());
        $tokens = $this->jsonResponse();
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertArrayNotHasKey('id_token', $tokens);

        $claims = $this->jwtClaims($tokens['access_token']);
        self::assertSame('http://localhost', $claims['iss'] ?? null);
        self::assertSame('oidc-test-api-client', $claims['sub'] ?? null);
        $scopes = $claims['scopes'] ?? null;
        self::assertIsArray($scopes);
        self::assertSame('api:read', $scopes[0] ?? null);
        $audience = $claims['aud'] ?? null;
        self::assertContains('urn:centralized-identity:api', is_array($audience) ? $audience : [$audience]);
        self::assertContains('oidc-test-api-client', is_array($audience) ? $audience : [$audience]);
        self::assertIsNumeric($claims['exp'] ?? null);
        self::assertIsNumeric($claims['iat'] ?? null);
        self::assertLessThanOrEqual(300.0, (float) $claims['exp'] - (float) $claims['iat']);

        $this->client->request('GET', '/userinfo', [], [], ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token']]);
        self::assertSame(401, $this->client->getResponse()->getStatusCode());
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
        ?string $scope = 'openid,email',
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
        self::assertSelectorTextContains('h1', 'Continue to '.$clientName);
        self::assertSelectorExists('input[name="_token"]');
        $requestedScopes = $scope === null
            ? static::getContainer()->getParameter('league.oauth2_server.scopes.default')
            : array_map(trim(...), explode(',', $scope));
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
        string $scope = 'openid,email',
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
        string $scope = 'openid,email',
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
        string $issuer = 'http://localhost',
        string $audience = self::API_AUDIENCE,
        string $requiredScope = 'api:read',
    ): bool {
        if ($jwt === '' || $issuer === '' || $audience === '') {
            return false;
        }

        $header = $this->jwtHeader($jwt);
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

        $scopes = $token->claims()->get('scopes', []);

        return is_array($scopes) && in_array($requiredScope, $scopes, true);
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
        array $scopes = ['api:read'],
    ): string {
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText(self::$privateKey),
            InMemory::plainText(self::$publicKey),
        );
        $token = $configuration->builder()
            ->issuedBy($issuer)
            ->relatedTo('test-user-subject')
            ->permittedFor($audience)
            ->issuedAt($issuedAt)
            ->expiresAt($issuedAt->modify('+5 minutes'))
            ->withHeader('kid', $keyId)
            ->withClaim('scopes', $scopes)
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
}
