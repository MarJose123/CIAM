<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Controller\AccountSettingsController;
use App\Controller\RegisteredOidcClientManagementController;
use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\Organization;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountState;
use App\Oidc\OidcConsentGenerationStore;
use App\Oidc\OidcConsentGrantService;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\Routing\RouterInterface;

final class RegisteredOidcClientManagementControllerTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const OWNER_PASSWORD = 'owner test password';

    private KernelBrowser $browser;
    private EntityManagerInterface $entityManager;
    private LocalAccount $owner;
    private Organization $organization;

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
        if ($privateKey === '' || $details['key'] === '') {
            self::fail('OpenSSL returned an empty signing key.');
        }

        self::setTestEnvironmentVariable('OAUTH_PRIVATE_KEY', $privateKey);
        self::setTestEnvironmentVariable('OAUTH_PUBLIC_KEY', $details['key']);
        self::setTestEnvironmentVariable('OAUTH_PASSPHRASE', '');
        self::setTestEnvironmentVariable('OAUTH_ENCRYPTION_KEY', bin2hex(random_bytes(16)));
    }

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->browser = static::createClient();
        $this->browser->disableReboot();

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $this->browser->setServerParameter('REMOTE_ADDR', sprintf('198.51.100.%d', random_int(10, 240)));
        [$this->owner, $this->organization] = $this->createOwner('applications-owner', true);
        $this->loginUser($this->browser, $this->owner);
    }

    public function testApplicationRoutesResolveToTheirIntendedControllers(): void
    {
        $router = static::getContainer()->get('router');
        self::assertInstanceOf(RouterInterface::class, $router);

        self::assertSame(
            RegisteredOidcClientManagementController::class.'::index',
            $router->match('/account/applications')['_controller'],
        );
        self::assertSame(
            AccountSettingsController::class.'::connectedApplications',
            $router->match('/account/connected-applications')['_controller'],
        );
    }

    public function testConsumerScopeChoicesShowApiNameScopeIdAndDescription(): void
    {
        $crawler = $this->browser->request('GET', '/account/applications');

        self::assertResponseIsSuccessful();
        $form = $crawler->filter('form')->first();
        self::assertCount(1, $form);
        $formText = $form->text();
        self::assertStringContainsString('Application A API', $formText);
        self::assertStringContainsString('appA.users.READ', $formText);
        self::assertStringContainsString('Read users.', $formText);
        self::assertCount(1, $form->filter('input[name="registered_oidc_client[scopes][]"][value="appA.users.READ"]'));
    }

    public function testVerifiedOwnerCreatesConfidentialClientWithHashedOneTimeSecret(): void
    {
        $crawler = $this->postCreate();

        self::assertResponseStatusCodeSame(201);
        $cacheControl = $this->browser->getResponse()->headers->get('Cache-Control');
        self::assertIsString($cacheControl);
        self::assertStringContainsString('private', $cacheControl);
        self::assertStringContainsString('no-store', $cacheControl);
        $secret = $crawler->filter('code')->text();
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $secret);

        $client = $this->clientRepository()->findConsumerClientsForOrganization($this->organization)[0] ?? null;
        self::assertInstanceOf(RegisteredOidcClient::class, $client);
        self::assertSame(RegisteredOidcClientPurpose::ConsumerApi, $client->getClientPurpose());
        $clientOrganization = $client->getOrganization();
        self::assertInstanceOf(Organization::class, $clientOrganization);
        self::assertSame($this->organization->getId(), $clientOrganization->getId());
        self::assertSame('confidential', $client->getClientType()->value);
        self::assertSame('client_secret_basic', $client->getTokenEndpointAuthMethod());
        self::assertSame('client_credentials', (string) $client->getGrants()[0]);
        self::assertSame(['appA.users.READ'], array_map(strval(...), $client->getScopes()));
        self::assertSame([], $client->getRedirectUris());
        self::assertSame([], $this->consentRepository()->findForClient($client));
        self::assertNotSame($secret, $client->getSecret());

        $hasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        self::assertTrue($hasher->verify((string) $client->getSecret(), $secret));

        $this->browser->request('GET', '/account/applications');
        self::assertResponseIsSuccessful();
        self::assertStringNotContainsString($secret, (string) $this->browser->getResponse()->getContent());
    }

    public function testDelegatedRegistrationAddsRefreshOnlyAsAuthorizationCodeCompanion(): void
    {
        $this->postCreate([
            'clientType' => 'public',
            'grantType' => 'authorization_code',
            'allowRefreshTokens' => true,
            'scopes' => ['appA.users.READ'],
            'redirectUris' => 'https://client.example.test/callback',
        ]);

        self::assertResponseStatusCodeSame(201);
        $client = $this->clientRepository()->findConsumerClientsForOrganization($this->organization)[0] ?? null;
        self::assertInstanceOf(RegisteredOidcClient::class, $client);
        self::assertSame(['authorization_code', 'refresh_token'], array_map(strval(...), $client->getGrants()));
        self::assertSame(['appA.users.READ', 'offline_access'], array_map(strval(...), $client->getScopes()));
        self::assertSame([], $this->consentRepository()->findForClient($client));
    }

    public function testRefreshGrantCannotBeStandaloneOrAddedToClientCredentials(): void
    {
        $this->postCreate([
            'clientType' => 'public',
            'grantType' => 'refresh_token',
            'allowRefreshTokens' => true,
            'scopes' => ['appA.users.READ'],
            'redirectUris' => 'https://client.example.test/callback',
        ]);
        self::assertNotSame(201, $this->browser->getResponse()->getStatusCode());
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));

        $this->postCreate([
            'clientType' => 'confidential',
            'grantType' => 'client_credentials',
            'allowRefreshTokens' => true,
            'scopes' => ['appA.users.READ'],
            'redirectUris' => '',
        ]);
        self::assertResponseStatusCodeSame(422);
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));
    }

    public function testUpdatingDelegatedClientRefreshPermissionRevokesPriorConsent(): void
    {
        $client = $this->createAuthorizationClient();
        $this->persistConsent($client, ['appA.users.READ']);

        $this->postUpdate($client, ['allowRefreshTokens' => true]);

        self::assertResponseStatusCodeSame(303);
        $updatedClient = $this->clientRepository()->findByClientId($client->getClientId());
        self::assertInstanceOf(RegisteredOidcClient::class, $updatedClient);
        self::assertSame(['authorization_code', 'refresh_token'], array_map(strval(...), $updatedClient->getGrants()));
        self::assertSame(['appA.users.READ', 'offline_access'], array_map(strval(...), $updatedClient->getScopes()));
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient));

        $this->persistConsent($updatedClient, ['appA.users.READ', 'offline_access']);
        $this->postUpdate($updatedClient);
        self::assertResponseStatusCodeSame(303);
        self::assertSame(
            ['appA.users.READ', 'offline_access'],
            $this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient)?->getScopes(),
        );
    }

    public function testClientCreationRequiresStepUpAndBothCsrfTokens(): void
    {
        $page = $this->browser->request('GET', '/account/applications');
        self::assertResponseIsSuccessful();
        self::assertCount(1, $page->filter('input[name="current_password"]'));
        self::assertCount(1, $page->filter('input[name="_csrf_token"]'));

        $this->postCreate(password: null);
        self::assertResponseStatusCodeSame(422);
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));

        $this->postCreate(password: 'invalid owner password');
        self::assertResponseStatusCodeSame(422);
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));

        $this->postCreate(validActionCsrf: false);
        self::assertResponseStatusCodeSame(403);
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));

        $this->postCreate(validFormCsrf: false);
        self::assertNotSame(201, $this->browser->getResponse()->getStatusCode());
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));
    }

    public function testRejectsWildcardCallbackAndInvalidGrantConfiguration(): void
    {
        $crawler = $this->postCreate([
            'clientType' => 'public',
            'grantType' => 'authorization_code',
            'redirectUris' => "https://client.example.test/callback\nhttps://*.example.test/other",
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertStringContainsString('A callback must be an exact absolute URI', $crawler->text());
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));

        $this->postCreate([
            'clientType' => 'public',
            'grantType' => 'client_credentials',
            'redirectUris' => '',
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertSame([], $this->clientRepository()->findConsumerClientsForOrganization($this->organization));
    }

    public function testOwnerCannotInspectAnotherOrganizationsOrFirstPartyClient(): void
    {
        [, $otherOrganization] = $this->createOwner('other-applications-owner', true);
        $otherClient = new RegisteredOidcClient('Other organization app', 'other-org-client', null);
        $otherClient->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $otherOrganization);
        $otherClient->setGrants(new Grant('client_credentials'));
        $otherClient->setScopes(new Scope('appA.users.READ'));
        $clientHasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $clientHasher);
        $firstParty = new RegisteredOidcClient('Operator web app', 'app_a_web', $clientHasher->hash('test-only-secret'));
        $firstParty->setPurpose(RegisteredOidcClientPurpose::FirstPartyWeb, null);
        $firstParty->setGrants(new Grant('authorization_code'));
        $firstParty->setScopes(new Scope('openid'), new Scope('profile'), new Scope('email'));
        $firstParty->setRedirectUris(new RedirectUri('https://app-a.example.test/oidc/callback'));
        $firstParty->setPkceRequired(true);
        $this->entityManager->persist($otherClient);
        $this->entityManager->persist($firstParty);
        $this->entityManager->flush();

        $this->browser->request('GET', '/account/applications/other-org-client');
        self::assertResponseStatusCodeSame(404);
        $this->browser->request('GET', '/account/applications/app_a_web');
        self::assertResponseStatusCodeSame(404);
        $crawler = $this->browser->request('GET', '/account/applications');
        self::assertResponseIsSuccessful();
        self::assertStringNotContainsString('Operator web app', $crawler->text());
        self::assertStringNotContainsString('Other organization app', $crawler->text());
    }

    public function testUnverifiedOrganizationOwnerCannotOpenSelfServiceManagement(): void
    {
        [$unverifiedOwner] = $this->createOwner('unverified-applications-owner', false);
        $this->loginUser($this->browser, $unverifiedOwner);
        $this->browser->request('GET', '/account/applications');

        self::assertResponseStatusCodeSame(403);
    }

    public function testConfigurationUpdateRequiresStepUpAndCallbackChangeRequiresFreshConsent(): void
    {
        $client = $this->createAuthorizationClient();
        $reauthentication = static::getContainer()->get(AccountReauthenticationService::class);
        self::assertInstanceOf(AccountReauthenticationService::class, $reauthentication);
        $session = $this->browser->getRequest()->getSession();
        self::assertTrue($reauthentication->bindSuccessfulAuthentication(
            $this->owner,
            $session,
        ));
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($this->owner, $session));
        $session->save();
        $clientId = $client->getClientId();
        $details = $this->browser->request('GET', '/account/applications/'.$clientId);
        $updateForm = $details->filter(sprintf('form[action="/account/applications/%s/update"]', $clientId));
        self::assertCount(1, $updateForm->filter('input[name="_csrf_token"]'));
        self::assertCount(1, $updateForm->filter('input[name="current_password"]'));
        $this->persistConsent($client, ['appA.users.READ']);
        $newCallback = 'https://updated-client.example.test/callback';

        $this->postUpdate($client, ['redirectUris' => $newCallback], password: null);
        self::assertResponseStatusCodeSame(422);
        $clientAfterMissingStepUp = $this->clientRepository()->findByClientId($clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $clientAfterMissingStepUp);
        self::assertSame(['https://client.example.test/callback'], array_map(strval(...), $clientAfterMissingStepUp->getRedirectUris()));
        self::assertNotNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $this->postUpdate($client, ['redirectUris' => $newCallback], password: self::OWNER_PASSWORD, validActionCsrf: false);
        self::assertResponseStatusCodeSame(403);
        $clientAfterInvalidCsrf = $this->clientRepository()->findByClientId($clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $clientAfterInvalidCsrf);
        self::assertSame(['https://client.example.test/callback'], array_map(strval(...), $clientAfterInvalidCsrf->getRedirectUris()));
        self::assertNotNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $this->postUpdate($client, ['redirectUris' => $newCallback]);
        self::assertResponseStatusCodeSame(303);
        $updatedClient = $this->clientRepository()->findByClientId($clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $updatedClient);
        self::assertSame([$newCallback], array_map(strval(...), $updatedClient->getRedirectUris()));
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient));
        self::assertEquals(1, $this->entityManager->getConnection()->fetchOne(
            "SELECT COUNT(*) FROM identity_audit_events WHERE account_id = :account_id AND event_type = 'account.oidc_consent_revoked'",
            ['account_id' => $this->owner->getId()],
        ));

        $challenge = rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '=');
        $authorizationQuery = http_build_query([
            'client_id' => $clientId,
            'redirect_uri' => $newCallback,
            'response_type' => 'code',
            'scope' => 'appA.users.READ',
            'state' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(16)),
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);
        $this->browser->request('GET', '/authorize?'.$authorizationQuery);
        self::assertResponseRedirects();
        $location = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertStringStartsWith('/oidc/consent/', $location);
        $this->browser->followRedirect();
        self::assertSelectorTextSame('h1', 'Review access request');
    }

    public function testOpenConsentTicketIsRejectedAfterCallbackAndScopeChange(): void
    {
        $client = $this->createAuthorizationClient();
        $this->persistConsent($client, ['appA.users.READ']);
        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );

        $newCallback = 'https://updated-client.example.test/callback';
        $this->postUpdate($client, [
            'redirectUris' => $newCallback,
            'scopes' => ['appB.orders.READ'],
        ]);
        self::assertResponseStatusCodeSame(303);
        $updatedClient = $this->clientRepository()->findByClientId($client->getClientId());
        self::assertInstanceOf(RegisteredOidcClient::class, $updatedClient);
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient));
        self::assertSame(1, $this->consentGenerationStore()->currentGeneration(
            $this->owner->getId() ?? throw new \LogicException('The owner must be persisted.'),
            $updatedClient->getClientId(),
        ));

        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(404);
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient));

        $this->openConsentPage($client->getClientId(), $newCallback, 'appB.orders.READ');
        self::assertSelectorTextSame('h1', 'Review access request');
    }

    public function testCompletedDecisionIsRejectedAfterClientConfigurationChanges(): void
    {
        $client = $this->createAuthorizationClient();
        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );

        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(303);
        $authorizationLocation = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($authorizationLocation);
        self::assertNotNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
        self::assertSame(1, $this->consentGenerationStore()->currentGeneration(
            $this->owner->getId() ?? throw new \LogicException('The owner must be persisted.'),
            $client->getClientId(),
        ));

        $this->postUpdate($client, ['name' => 'Updated client display name']);
        self::assertResponseStatusCodeSame(303);
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $this->browser->request('GET', $authorizationLocation);
        self::assertResponseRedirects();
        self::assertStringStartsWith('/oidc/consent/', (string) $this->browser->getResponse()->headers->get('Location'));
        $this->browser->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorTextSame('h1', 'Review access request');
    }

    public function testAccountRevocationInvalidatesPendingConsentAndFreshConsentSucceeds(): void
    {
        $client = $this->createAuthorizationClient();
        $grants = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $grants);
        self::assertSame(1, $grants->grantScopes(
            $this->managedOwner(),
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));

        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );
        $this->revokeConsentFromAccountPage($client->getClientId());
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
        $accountId = $this->owner->getId();
        self::assertNotNull($accountId);
        self::assertSame(2, $this->consentGenerationStore()->currentGeneration($accountId, $client->getClientId()));

        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(404);
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $freshPending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );
        $this->browser->request('POST', '/oidc/consent/'.$freshPending['ticket'], [
            '_token' => $freshPending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(303);
        self::assertNotNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
        self::assertSame(3, $this->consentGenerationStore()->currentGeneration($accountId, $client->getClientId()));
    }

    public function testRevocationInvalidatesCompletedDecisionBeforeAuthorizationCodeIssuance(): void
    {
        $client = $this->createAuthorizationClient();
        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );
        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(303);
        $authorizationLocation = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($authorizationLocation);
        self::assertNotNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $this->revokeConsentFromAccountPage($client->getClientId());
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
        $accountId = $this->owner->getId();
        self::assertNotNull($accountId);
        self::assertSame(2, $this->consentGenerationStore()->currentGeneration($accountId, $client->getClientId()));
        $this->browser->request('GET', $authorizationLocation);

        self::assertResponseRedirects();
        self::assertStringStartsWith('/oidc/consent/', (string) $this->browser->getResponse()->headers->get('Location'));
        $authorizationCodeCount = filter_var($this->entityManager->getConnection()->fetchOne(
            'SELECT COUNT(*) FROM oauth2_authorization_code WHERE client = :client AND user_identifier = :subject',
            ['client' => $client->getClientId(), 'subject' => $this->owner->getSubjectId()],
        ), FILTER_VALIDATE_INT);
        self::assertSame(0, $authorizationCodeCount);
        $this->browser->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorTextSame('h1', 'Review access request');
    }

    public function testNoopGrantDoesNotStaleAnOpenConsentTicket(): void
    {
        $client = $this->createAuthorizationClient();
        $grants = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $grants);
        self::assertSame(1, $grants->grantScopes(
            $this->managedOwner(),
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));
        $accountId = $this->owner->getId();
        self::assertNotNull($accountId);
        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );

        self::assertSame(1, $grants->grantScopes(
            $this->managedOwner(),
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            1,
        ));
        self::assertSame(1, $this->consentGenerationStore()->currentGeneration($accountId, $client->getClientId()));
        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);
        self::assertResponseStatusCodeSame(303);
        $authorizationLocation = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($authorizationLocation);

        $this->browser->request('GET', $authorizationLocation);
        self::assertResponseRedirects();
        $callbackLocation = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($callbackLocation);
        self::assertStringStartsWith('https://client.example.test/callback?', $callbackLocation);
        $callbackQuery = parse_url($callbackLocation, PHP_URL_QUERY);
        self::assertIsString($callbackQuery);
        parse_str($callbackQuery, $callbackParameters);
        self::assertIsString($callbackParameters['code'] ?? null);
    }

    public function testConsentConfigurationFingerprintChangesWhenOrganizationChanges(): void
    {
        $client = $this->createAuthorizationClient();
        $fingerprint = $client->getConsentConfigurationFingerprint();
        $defaultOrganization = $this->entityManager->getRepository(Organization::class)->findOneBy(['default' => true]);
        self::assertInstanceOf(Organization::class, $defaultOrganization);
        self::assertNotSame($client->getOrganization()?->getId(), $defaultOrganization->getId());

        $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $defaultOrganization);
        $this->entityManager->flush();

        self::assertNotSame($fingerprint, $client->getConsentConfigurationFingerprint());
    }

    public function testConsentApprovalIsRejectedWhenAccountIsDisabledAfterConsentPageOpens(): void
    {
        $client = $this->createAuthorizationClient();
        self::assertTrue($this->owner->isActive());
        $pending = $this->openConsentPage(
            $client->getClientId(),
            'https://client.example.test/callback',
            'appA.users.READ',
        );

        $ownerId = $this->owner->getId();
        self::assertNotNull($ownerId);
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $managedOwner = $entityManager->find(LocalAccount::class, $ownerId);
        self::assertInstanceOf(LocalAccount::class, $managedOwner);
        $managedOwner->setWorkflowState(AccountState::Disabled->value);
        $this->entityManager->flush();
        self::assertFalse($managedOwner->isActive());

        $service = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $service);
        self::assertNull($service->grantScopes(
            $managedOwner,
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));

        $this->browser->request('POST', '/oidc/consent/'.$pending['ticket'], [
            '_token' => $pending['csrf_token'],
            'decision' => 'approve',
        ]);

        self::assertNotSame(303, $this->browser->getResponse()->getStatusCode());
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
    }

    public function testConsentGrantRejectsUnknownInactiveAndUnallowedClients(): void
    {
        $client = $this->createAuthorizationClient();
        $service = static::getContainer()->get(OidcConsentGrantService::class);
        self::assertInstanceOf(OidcConsentGrantService::class, $service);

        self::assertNull($service->grantScopes(
            $this->owner,
            $client->getClientId(),
            ['appB.orders.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));

        $client->setActive(false);
        $this->entityManager->flush();
        self::assertNull($service->grantScopes(
            $this->owner,
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));

        $client->setActive(true);
        $client->setGrants(new Grant('client_credentials'));
        $this->entityManager->flush();
        self::assertNull($service->grantScopes(
            $this->owner,
            $client->getClientId(),
            ['appA.users.READ'],
            $client->getConsentConfigurationFingerprint(),
            0,
        ));
        self::assertNull($service->grantScopes(
            $this->owner,
            'unknown-oauth-client',
            ['appA.users.READ'],
            hash('sha256', 'unknown-oauth-client'),
            0,
        ));
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $client));
    }

    public function testScopeChangeInvalidatesConsentAndNoopUpdatePreservesFreshConsent(): void
    {
        $client = $this->createAuthorizationClient();
        $this->persistConsent($client, ['appA.users.READ']);

        $this->postUpdate($client, ['scopes' => ['appB.orders.READ']]);
        self::assertResponseStatusCodeSame(303);
        $updatedClient = $this->clientRepository()->findByClientId($client->getClientId());
        self::assertInstanceOf(RegisteredOidcClient::class, $updatedClient);
        self::assertSame(['appB.orders.READ'], array_map(strval(...), $updatedClient->getScopes()));
        self::assertNull($this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient));

        $this->persistConsent($updatedClient, ['appB.orders.READ']);
        $this->postUpdate($updatedClient);
        self::assertResponseStatusCodeSame(303);
        $consent = $this->consentRepository()->findForAccountAndClient($this->owner, $updatedClient);
        self::assertInstanceOf(OidcConsentGrant::class, $consent);
        self::assertSame(['appB.orders.READ'], $consent->getScopes());
    }

    public function testSecretRotationAndIdempotentDeactivationRevokeTokens(): void
    {
        $this->postCreate();
        self::assertResponseStatusCodeSame(201);
        $client = $this->clientRepository()->findConsumerClientsForOrganization($this->organization)[0] ?? null;
        self::assertInstanceOf(RegisteredOidcClient::class, $client);
        $clientId = $client->getClientId();
        $oldSecret = $this->browser->getCrawler()->filter('code')->text();
        $accessTokenId = str_pad('fixture-access', 80, 'a');
        $refreshTokenId = str_pad('fixture-refresh', 80, 'b');
        $expiry = (new \DateTimeImmutable('+1 day'))->format('Y-m-d H:i:s');
        $connection = $this->entityManager->getConnection();
        $connection->insert('oauth2_access_token', [
            'identifier' => $accessTokenId,
            'expiry' => $expiry,
            'user_identifier' => $this->owner->getSubjectId(),
            'client' => $clientId,
            'scopes' => 'appA.users.READ',
            'revoked' => 'false',
        ]);
        $connection->insert('oauth2_refresh_token', [
            'identifier' => $refreshTokenId,
            'expiry' => $expiry,
            'revoked' => 'false',
            'access_token' => $accessTokenId,
        ]);

        $detail = $this->browser->request('GET', '/account/applications/'.$clientId);
        $csrf = $detail->filter(sprintf('form[action="/account/applications/%s/rotate-secret"] input[name="_csrf_token"]', $clientId))->attr('value');
        $crawler = $this->browser->request('POST', '/account/applications/'.$clientId.'/rotate-secret', [
            '_csrf_token' => $csrf,
            'current_password' => self::OWNER_PASSWORD,
        ]);
        self::assertResponseIsSuccessful();
        $rotatedSecret = $crawler->filter('code')->text();
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $rotatedSecret);
        self::assertNotSame($oldSecret, $rotatedSecret);

        $client = $this->clientRepository()->findByClientId($clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $client);
        $hasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        self::assertTrue($hasher->verify((string) $client->getSecret(), $rotatedSecret));
        self::assertFalse($hasher->verify((string) $client->getSecret(), $oldSecret));
        self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_access_token WHERE identifier = :identifier', ['identifier' => $accessTokenId]));
        self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_refresh_token WHERE identifier = :identifier', ['identifier' => $refreshTokenId]));

        $detail = $this->browser->request('GET', '/account/applications/'.$clientId);
        $deactivateCsrf = $detail->filter(sprintf('form[action="/account/applications/%s/deactivate"] input[name="_csrf_token"]', $clientId))->attr('value');
        $crawler = $this->browser->request('POST', '/account/applications/'.$clientId.'/deactivate', ['_csrf_token' => $deactivateCsrf]);
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('deactivated and its outstanding tokens were revoked', $crawler->text());

        $crawler = $this->browser->request('POST', '/account/applications/'.$clientId.'/deactivate', ['_csrf_token' => $deactivateCsrf]);
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('already deactivated', $crawler->text());
        $client = $this->clientRepository()->findByClientId($clientId);
        self::assertInstanceOf(RegisteredOidcClient::class, $client);
        self::assertFalse($client->isActive());
    }

    private function clientRepository(): RegisteredOidcClientRepository
    {
        $repository = static::getContainer()->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $repository);

        return $repository;
    }

    private function consentRepository(): OidcConsentGrantRepository
    {
        $repository = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $repository);

        return $repository;
    }

    private function consentGenerationStore(): OidcConsentGenerationStore
    {
        $store = static::getContainer()->get(OidcConsentGenerationStore::class);
        self::assertInstanceOf(OidcConsentGenerationStore::class, $store);

        return $store;
    }

    private function managedOwner(): LocalAccount
    {
        $ownerId = $this->owner->getId();
        self::assertNotNull($ownerId);
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $owner = $entityManager->find(LocalAccount::class, $ownerId);
        self::assertInstanceOf(LocalAccount::class, $owner);

        return $owner;
    }

    private function createAuthorizationClient(): RegisteredOidcClient
    {
        $this->postCreate([
            'clientType' => 'public',
            'grantType' => 'authorization_code',
            'scopes' => ['appA.users.READ'],
            'redirectUris' => 'https://client.example.test/callback',
        ]);
        self::assertResponseStatusCodeSame(201);
        $client = $this->clientRepository()->findConsumerClientsForOrganization($this->organization)[0] ?? null;
        self::assertInstanceOf(RegisteredOidcClient::class, $client);

        return $client;
    }

    /** @param list<string> $scopes */
    private function persistConsent(RegisteredOidcClient $client, array $scopes): void
    {
        $ownerId = $this->owner->getId();
        self::assertNotNull($ownerId);
        $owner = $this->entityManager->find(LocalAccount::class, $ownerId);
        self::assertInstanceOf(LocalAccount::class, $owner);
        $managedClient = $this->entityManager->find(RegisteredOidcClient::class, $client->getClientId());
        self::assertInstanceOf(RegisteredOidcClient::class, $managedClient);
        $this->entityManager->persist(new OidcConsentGrant($owner, $managedClient, $scopes));
        $this->entityManager->flush();
    }

    /** @return array{ticket: string, csrf_token: string} */
    private function openConsentPage(string $clientId, string $redirectUri, string $scope): array
    {
        $query = http_build_query([
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => $scope,
            'state' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(16)),
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            'prompt' => 'consent',
        ], '', '&', PHP_QUERY_RFC3986);
        $this->browser->request('GET', '/authorize?'.$query);
        self::assertResponseRedirects();
        $location = $this->browser->getResponse()->headers->get('Location');
        self::assertIsString($location);
        self::assertStringStartsWith('/oidc/consent/', $location);
        $ticket = substr($location, strlen('/oidc/consent/'));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $ticket);

        $crawler = $this->browser->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorTextSame('h1', 'Review access request');
        $csrfToken = $crawler->filter('input[name="_token"]')->attr('value');
        self::assertIsString($csrfToken);

        return ['ticket' => $ticket, 'csrf_token' => $csrfToken];
    }

    /** @param array<string, mixed> $overrides */
    private function postUpdate(
        RegisteredOidcClient $client,
        array $overrides = [],
        ?string $password = self::OWNER_PASSWORD,
        bool $validActionCsrf = true,
    ): Crawler {
        $clientId = $client->getClientId();
        $crawler = $this->browser->request('GET', '/account/applications/'.$clientId);
        self::assertResponseIsSuccessful();
        $formSelector = sprintf('form[action="/account/applications/%s/update"]', $clientId);
        $updateToken = $crawler->filter($formSelector.' input[name="registered_oidc_client[_token]"]')->attr('value');
        $actionToken = $crawler->filter($formSelector.' input[name="_csrf_token"]')->attr('value');
        self::assertIsString($updateToken);
        self::assertIsString($actionToken);
        $payload = array_replace([
            'name' => $client->getName(),
            'grantType' => array_map(strval(...), $client->getGrants())[0] ?? 'authorization_code',
            'allowRefreshTokens' => in_array('refresh_token', array_map(strval(...), $client->getGrants()), true),
            'scopes' => array_values(array_filter(
                array_map(strval(...), $client->getScopes()),
                static fn (string $scope): bool => $scope !== 'offline_access',
            )),
            'redirectUris' => implode("\n", array_map(strval(...), $client->getRedirectUris())),
            '_token' => $updateToken,
        ], $overrides);
        if (($payload['allowRefreshTokens'] ?? false) !== true) {
            unset($payload['allowRefreshTokens']);
        }
        $request = [
            '_csrf_token' => $validActionCsrf ? $actionToken : 'invalid-action-token',
            'registered_oidc_client' => $payload,
        ];
        if ($password !== null) {
            $request['current_password'] = $password;
        }

        return $this->browser->request('POST', '/account/applications/'.$clientId.'/update', $request);
    }

    /** @param array<string, mixed> $overrides */
    private function postCreate(
        array $overrides = [],
        ?string $password = self::OWNER_PASSWORD,
        bool $validActionCsrf = true,
        bool $validFormCsrf = true,
    ): Crawler {
        $crawler = $this->browser->request('GET', '/account/applications');
        $reauthentication = static::getContainer()->get(AccountReauthenticationService::class);
        self::assertInstanceOf(AccountReauthenticationService::class, $reauthentication);
        self::assertTrue($reauthentication->isFresh($this->owner, $this->browser->getRequest()->getSession()));
        self::assertResponseIsSuccessful();
        $token = $crawler->filter('input[name="registered_oidc_client[_token]"]')->attr('value');
        $actionToken = $crawler->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($token);
        self::assertIsString($actionToken);
        $payload = array_replace([
            'name' => 'Inventory integration',
            'clientType' => 'confidential',
            'grantType' => 'client_credentials',
            'allowRefreshTokens' => false,
            'scopes' => ['appA.users.READ'],
            'redirectUris' => '',
            '_token' => $validFormCsrf ? $token : 'invalid-form-token',
        ], $overrides);
        if (($payload['allowRefreshTokens'] ?? false) !== true) {
            unset($payload['allowRefreshTokens']);
        }

        $request = [
            '_csrf_token' => $validActionCsrf ? $actionToken : 'invalid-action-token',
            'registered_oidc_client' => $payload,
        ];
        if ($password !== null) {
            $request['current_password'] = $password;
        }

        return $this->browser->request('POST', '/account/applications', $request);
    }

    private function revokeConsentFromAccountPage(string $clientId): void
    {
        $crawler = $this->browser->request('GET', '/account/connected-applications');
        self::assertResponseIsSuccessful();
        $form = $crawler->filter(sprintf('form[action="/account/applications/%s/revoke"]', $clientId));
        $csrfToken = $form->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->browser->request('POST', '/account/applications/'.$clientId.'/revoke', [
            '_csrf_token' => $csrfToken,
            'current_password' => self::OWNER_PASSWORD,
        ]);
        self::assertResponseRedirects('/account/connected-applications');
    }

    /** @return array{LocalAccount, Organization} */
    private function createOwner(string $suffix, bool $verified): array
    {
        $account = new LocalAccount($suffix.'@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setRegistrationNames('Test', 'Owner');
        $account->setWorkflowState(AccountState::Active->value);
        $account->setRoles(['ROLE_USER']);
        if ($verified) {
            $account->markPrimaryEmailVerified(new \DateTimeImmutable());
        }

        $userPasswordHasher = static::getContainer()->get(UserPasswordHasherInterface::class);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $userPasswordHasher);
        $account->setPasswordHash($userPasswordHasher->hashPassword($account, self::OWNER_PASSWORD));
        $this->entityManager->persist($account);
        $this->entityManager->flush();
        $organization = OrganizationAccountFixture::makeOwner($this->entityManager, $account, 'Test org '.$suffix);

        return [$account, $organization];
    }

    private static function setTestEnvironmentVariable(string $name, string $value): void
    {
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv($name.'='.$value);
    }
}
