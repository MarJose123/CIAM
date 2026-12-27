<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountState;
use App\Identity\SocialProviderConfiguration;
use App\Identity\WebAuthnAuthentication;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\FakeOAuth2Provider;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use KnpU\OAuth2ClientBundle\Client\ClientRegistry;
use KnpU\OAuth2ClientBundle\Client\OAuth2Client;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

final class AccountReauthenticationTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;
    private const PASSWORD = 'a sufficiently long account password';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private MockClock $clock;
    private string $remoteAddress;

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->client = static::createClient();
        $this->client->disableReboot();

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        PostgreSqlDatabaseCleaner::migrate($kernel);

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->clock = $this->service(MockClock::class);
        self::assertSame($this->clock->now()->getTimestamp(), $this->service(ClockInterface::class)->now()->getTimestamp());
        $this->remoteAddress = sprintf('198.51.100.%d', random_int(10, 240));
        $this->client->setServerParameter('REMOTE_ADDR', $this->remoteAddress);
        $this->client->setServerParameter('HTTP_ACCEPT', 'text/html');
        $this->client->setServerParameter('HTTP_SEC_FETCH_SITE', 'same-origin');
        $this->client->setServerParameter('HTTP_SEC_FETCH_MODE', 'navigate');
        $this->client->setServerParameter('HTTP_SEC_FETCH_DEST', 'document');
        $this->resetLimiter('limiter.identity_authentication_ip', $this->remoteAddress);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testChallengeGetReturnsNoStoreHtmlPasswordForm(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account/reauthenticate');

        self::assertResponseIsSuccessful();
        self::assertStringContainsString('text/html', (string) $this->client->getResponse()->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        $form = $this->client->getCrawler()->filterXPath('//form[.//input[@name="password"]]');
        self::assertCount(1, $form);
        self::assertSame('post', $form->attr('method'));
        self::assertCount(1, $form->filter('input[name="_csrf_token"]'));
        self::assertCount(1, $form->filter('input[name="password"]'));
    }

    public function testAccountPagesUseTheManageAccountDocumentTitle(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        foreach (['/account/profile', '/account/profile/edit', '/account/reauthenticate', '/account/organization/transfers'] as $path) {
            $this->client->request('GET', $path);

            self::assertResponseIsSuccessful();
            self::assertSelectorTextSame('title', 'Manage your account settings | CIAM');
        }
    }

    public function testAccountIndexRedirectsToProfile(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account');

        self::assertResponseRedirects('/account/profile', Response::HTTP_FOUND);
    }

    public function testProfileDashboardSkipLinkTargetsMainContentOutsideTheSidebar(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $crawler = $this->client->request('GET', '/account/profile');

        self::assertResponseIsSuccessful();
        self::assertSelectorTextSame('h1', 'Profile');
        self::assertCount(1, $crawler->filter('a.skip-link[href="#main-content"]'));
        self::assertCount(1, $crawler->filter('main#main-content'));
        self::assertCount(1, $crawler->filter('aside[aria-label="Account sections"]'));
        self::assertCount(0, $crawler->filter('main#main-content aside'));
    }

    public function testTestClockFixtureRequiresAdministratorRole(): void
    {
        $this->client->request('GET', '/_test/clock');
        self::assertResponseRedirects('/signin');

        $account = $this->createAccount(roles: ['ROLE_USER']);
        $this->signIn($account);
        $this->client->request('GET', '/_test/clock');

        self::assertResponseStatusCodeSame(403);
    }

    public function testTestClockFixtureRequiresCsrfAndSameOriginAndBoundsAdvances(): void
    {
        $account = $this->createAccount(roles: ['ROLE_ADMIN']);
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();

        $this->client->request('GET', '/_test/clock');
        self::assertResponseIsSuccessful();
        $token = $this->responseJson()['csrf_token'] ?? null;
        self::assertIsString($token);
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        $initialTimestamp = $this->clock->now()->getTimestamp();

        $this->postTestClockFixture(['_csrf_token' => 'invalid', 'action' => 'advance', 'seconds' => 1]);
        self::assertResponseStatusCodeSame(403);
        self::assertSame($initialTimestamp, $this->clock->now()->getTimestamp());

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 1], 'https://attacker.example');
        self::assertResponseStatusCodeSame(403);
        self::assertSame($initialTimestamp, $this->clock->now()->getTimestamp());

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 1]);
        self::assertResponseStatusCodeSame(409);
        self::assertSame($initialTimestamp, $this->clock->now()->getTimestamp());

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'freeze']);
        self::assertResponseIsSuccessful();
        self::assertSame('2026-12-22T12:00:00+00:00', $this->responseJson()['timestamp'] ?? null);

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 0]);
        self::assertResponseStatusCodeSame(422);
        self::assertSame($initialTimestamp, $this->clock->now()->getTimestamp());

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 601]);
        self::assertResponseStatusCodeSame(422);
        self::assertSame($initialTimestamp, $this->clock->now()->getTimestamp());

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 1]);
        self::assertResponseIsSuccessful();
        self::assertSame('2026-12-22T12:00:01+00:00', $this->responseJson()['timestamp'] ?? null);

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'advance', 'seconds' => 600]);
        self::assertResponseIsSuccessful();
        self::assertSame('2026-12-22T12:10:01+00:00', $this->responseJson()['timestamp'] ?? null);

        $this->client->request('GET', '/account/reauthenticate/status');
        self::assertResponseIsSuccessful();
        self::assertTrue($this->responseJson()['reauthentication_required'] ?? false);

        $this->postTestClockFixture(['_csrf_token' => $token, 'action' => 'resume']);
        self::assertResponseIsSuccessful();
        self::assertSame($this->clock->now()->format(DATE_ATOM), $this->responseJson()['timestamp'] ?? null);
    }

    public function testLocalSignInBindsAuthenticationBeforeTheAccountPage(): void
    {
        $account = $this->createAccount();
        $this->resetLimiter('limiter.identity_authentication', hash('sha256', $account->getEmail()));
        $this->client->request('GET', '/signin');
        $csrfToken = $this->client->getCrawler()->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/signin', [
            'email' => $account->getEmail(),
            'password' => self::PASSWORD,
            '_csrf_token' => $csrfToken,
        ]);

        self::assertResponseRedirects('/');
        $state = $this->client->getRequest()->getSession()->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertSame($account->getId(), $state['account_id'] ?? null);
        self::assertSame($account->getSecurityVersion(), $state['security_version'] ?? null);
        self::assertSame($this->clock->now()->getTimestamp(), $state['reauthenticated_at'] ?? null);
        self::assertSame($this->clock->now()->getTimestamp(), $state['last_activity'] ?? null);

        $this->client->request('GET', '/account/profile', server: [
            'HTTP_ACCEPT' => 'text/html, application/xhtml+xml',
            'HTTP_SEC_FETCH_SITE' => 'same-origin',
            'HTTP_SEC_FETCH_MODE' => 'cors',
            'HTTP_SEC_FETCH_DEST' => 'empty',
        ]);

        self::assertResponseIsSuccessful();
        self::assertSame($state['last_activity'], $this->sessionState()['last_activity']);

        $initialActivity = $this->sessionState()['last_activity'];
        $this->clock->modify('+30 seconds');
        $this->client->request('GET', '/account/profile', server: [
            'HTTP_ACCEPT' => 'text/html, application/xhtml+xml',
            'HTTP_SEC_FETCH_SITE' => 'same-origin',
            'HTTP_SEC_FETCH_MODE' => 'cors',
            'HTTP_SEC_FETCH_DEST' => 'empty',
        ]);

        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);
    }

    public function testOnlyFirstPartyTopLevelHtmlNavigationsAdvanceActivity(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();
        $initialActivity = $this->sessionState()['last_activity'];
        $this->clock->modify('+30 seconds');

        $this->client->request('GET', '/account/profile', server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']);
        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/profile', server: ['HTTP_SEC_FETCH_DEST' => 'iframe']);
        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/profile', server: [
            'HTTP_SEC_FETCH_MODE' => 'cors',
            'HTTP_SEC_FETCH_DEST' => 'empty',
            'HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest',
        ]);
        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/profile', server: [
            'HTTP_SEC_FETCH_SITE' => null,
            'HTTP_SEC_FETCH_MODE' => null,
            'HTTP_SEC_FETCH_DEST' => null,
        ]);
        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();
        self::assertSame($this->clock->now()->getTimestamp(), $this->sessionState()['last_activity']);
    }

    public function testFirstProtectedGetAtNineMinutesAndFiftyNineSecondsUsesAuthenticationTime(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $authenticatedAt = $this->clock->now()->getTimestamp();
        $this->clock->modify('+9 minutes 59 seconds');

        $this->client->request('GET', '/account/profile');

        self::assertResponseIsSuccessful();
        self::assertSame($this->clock->now()->getTimestamp(), $this->sessionState()['last_activity']);
        self::assertSame($authenticatedAt, $this->sessionState()['reauthenticated_at']);
    }

    public function testFirstProtectedGetAtTenMinutesRequiresStepUp(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $authenticatedAt = $this->clock->now()->getTimestamp();
        $this->clock->modify('+10 minutes');

        $this->client->request('GET', '/account/profile');

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame($authenticatedAt, $this->sessionState()['last_activity']);
    }

    public function testFirstProtectedPostAtNineMinutesAndFiftyNineSecondsPassesWithFormCsrf(): void
    {
        $account = $this->createAccount();
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->signIn($account);
        $csrfToken = $this->profileCsrfToken();
        $this->clock->modify('+9 minutes 59 seconds');

        $this->postProfile('Updated before the idle boundary', $csrfToken);

        self::assertResponseRedirects('/account/profile/edit', Response::HTTP_SEE_OTHER);
        self::assertSame('Updated before the idle boundary', $account->getDisplayName());
        self::assertSame($this->clock->now()->getTimestamp(), $this->sessionState()['last_activity']);
    }

    public function testFirstProtectedPostAtTenMinutesIsBlockedBeforeControllerEffects(): void
    {
        $account = $this->createAccount();
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->signIn($account);
        $csrfToken = $this->profileCsrfToken();
        $authenticatedAt = $this->clock->now()->getTimestamp();
        $this->clock->modify('+10 minutes');

        $this->postProfile('Must not be applied', $csrfToken);

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertSame($authenticatedAt, $this->sessionState()['last_activity']);
    }

    public function testCrossSiteAndNonNavigationFirstPostsDoNotAdvanceActivity(): void
    {
        $account = $this->createAccount();
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->signIn($account);
        $authenticatedAt = $this->clock->now()->getTimestamp();
        $this->clock->modify('+30 seconds');

        $this->client->request('POST', '/account', [
            'form' => ['display_name' => 'Must not be applied', '_token' => 'invalid'],
        ], server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']);

        self::assertResponseIsSuccessful();
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertSame($authenticatedAt, $this->sessionState()['last_activity']);

        $this->client->request('POST', '/account', [
            'form' => ['display_name' => 'Must not be applied', '_token' => 'invalid'],
        ], server: [
            'HTTP_SEC_FETCH_MODE' => 'cors',
            'HTTP_SEC_FETCH_DEST' => 'empty',
        ]);

        self::assertResponseIsSuccessful();
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertSame($authenticatedAt, $this->sessionState()['last_activity']);
    }

    public function testForbiddenAndNotFoundNavigationResponsesDoNotAdvanceActivity(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $initialActivity = $this->sessionState()['last_activity'];
        $this->clock->modify('+30 seconds');

        $this->client->request('GET', '/admin/accounts/retention');
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/not-found');
        self::assertResponseStatusCodeSame(Response::HTTP_NOT_FOUND);
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);
    }

    public function testProtectedGetPassesAtNineMinutesFiftyNineSeconds(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();

        $this->clock->modify('+9 minutes 59 seconds');
        $this->client->request('GET', '/account/profile');

        self::assertResponseIsSuccessful();
    }

    public function testProtectedGetBlocksAtTenMinutesAndReturnsToSafeOriginalGet(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $this->clock->modify('+10 minutes');

        $this->client->request('GET', '/account?section=security');
        self::assertResponseRedirects('/account/reauthenticate', 303);

        $csrfToken = $this->challengeCsrfToken();
        $this->submitChallenge(self::PASSWORD, $csrfToken);

        self::assertResponseRedirects('/account?section=security', 303);
    }

    public function testSensitivePagesRequireExplicitStepUpWhenIdleSessionIsFresh(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        foreach ([
            '/account/security',
            '/account/mfa',
            '/account/sessions',
            '/account/connected-applications',
        ] as $path) {
            $this->client->request('GET', $path);
            self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        }

        $session = $this->client->getRequest()->getSession();
        self::assertSame('/account/connected-applications', $session->get(AccountReauthenticationService::RETURN_PATH_KEY));
        self::assertTrue($this->service(AccountReauthenticationService::class)->isFresh($account, $session));
        self::assertFalse($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp($account, $session));

        $this->client->request('GET', '/account/reauthenticate');

        self::assertResponseIsSuccessful();
        self::assertStringContainsString("Since you're trying to perform a sensitive operation, we need re-verification to let you proceed.", (string) $this->client->getResponse()->getContent());
        self::assertCount(1, $this->client->getCrawler()->filterXPath('//form[.//input[@name="password"]]'));
    }

    public function testExplicitStepUpAllowsSensitivePagesAndPostActionsWithoutPrematureEffects(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->configureGoogleProvider();
        $mfaCsrfToken = $this->csrfToken('mfa_enrollment_start');
        $socialCsrfToken = $this->csrfToken('social_link_google');

        $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => $mfaCsrfToken]);
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        self::assertNull($account->getTotpSecret());

        $this->client->request('POST', '/account/social/google', ['_csrf_token' => $socialCsrfToken]);
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        self::assertArrayNotHasKey('identity.social_auth_flows', $this->client->getRequest()->getSession()->all());

        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());
        self::assertResponseRedirects('/account', Response::HTTP_SEE_OTHER);
        self::assertTrue($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));

        foreach ([
            '/account/security',
            '/account/mfa',
            '/account/sessions',
            '/account/connected-applications',
        ] as $path) {
            $this->client->request('GET', $path);
            self::assertResponseIsSuccessful();
        }

        $this->client->request('POST', '/account/mfa/enroll', ['_csrf_token' => $this->csrfToken('mfa_enrollment_start')]);
        self::assertResponseIsSuccessful();
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $persistedAccount = $this->entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $persistedAccount);
        self::assertNotNull($persistedAccount->getTotpSecret());

        $this->client->request('POST', '/account/social/google', ['_csrf_token' => $this->csrfToken('social_link_google')]);
        self::assertResponseRedirects();
        self::assertArrayHasKey('identity.social_auth_flows', $this->client->getRequest()->getSession()->all());
    }

    public function testNonRecommendedAccountPageStillRequiresOnlyIdleFreshness(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account/settings');

        self::assertResponseIsSuccessful();
        self::assertTrue($this->service(AccountReauthenticationService::class)->isFresh(
            $account,
            $this->client->getRequest()->getSession(),
        ));
        self::assertFalse($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));
    }

    public function testExplicitStepUpReturnsToRequestedSafeSensitivePage(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account/security?section=passkeys');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);

        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());

        self::assertResponseRedirects('/account/security?section=passkeys', Response::HTTP_SEE_OTHER);
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSame('/account/security?section=passkeys', $this->client->getRequest()->getRequestUri());
    }

    public function testExpiredExplicitStepUpIsRequiredWhileIdleSessionRemainsFresh(): void
    {
        self::assertSame(10800, AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS);
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account/security');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());
        self::assertTrue($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));

        $csrfToken = $this->challengeCsrfToken();
        for ($i = 0; $i < 19; ++$i) {
            $this->clock->modify('+9 minutes');
            $this->refreshIdleActivity($csrfToken);
        }
        $this->clock->modify('+539 seconds');
        $this->refreshIdleActivity($csrfToken);

        $this->client->request('GET', '/account/security');
        self::assertResponseIsSuccessful();

        $this->clock->modify('+1 second');
        $this->client->request('GET', '/account/security');

        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        self::assertTrue($this->service(AccountReauthenticationService::class)->isFresh(
            $account,
            $this->client->getRequest()->getSession(),
        ));
        self::assertFalse($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));
    }

    public function testIdleReauthenticationDoesNotGrantOrResetSensitiveStepUp(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);

        $this->client->request('GET', '/account/security');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());
        $confirmedAt = $this->sessionState()['step_up_at'] ?? null;
        self::assertIsInt($confirmedAt);

        $this->clock->modify('+10 minutes');
        $this->client->request('GET', '/account/profile');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());

        self::assertResponseRedirects('/account/profile', Response::HTTP_SEE_OTHER);
        self::assertSame($confirmedAt, $this->sessionState()['step_up_at'] ?? null);
        self::assertTrue($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));
    }

    public function testExpiredProtectedPostIsBlockedAndNeverReplayed(): void
    {
        $account = $this->createAccount();
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $this->clock->modify('+10 minutes');

        $this->client->request('POST', '/account', ['form' => ['display_name' => 'Must not be replayed']]);
        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame('Original display name', $account->getDisplayName());

        $this->submitChallenge(self::PASSWORD, $this->challengeCsrfToken());
        self::assertResponseRedirects('/account', 303);
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertFalse($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));
    }

    public function testAdminAccountRoutesAreAlsoProtected(): void
    {
        $account = $this->createAccount(roles: ['ROLE_ADMIN']);
        OrganizationAccountFixture::makeOwner($this->entityManager, $account, 'Admin Route Organization');
        $this->signIn($account);
        $this->client->request('GET', '/admin/accounts');
        self::assertResponseIsSuccessful();
        $this->clock->modify('+10 minutes');

        $invitedEmail = sprintf('reauth-admin-invite-%s@example.test', bin2hex(random_bytes(6)));
        $this->client->request('POST', '/admin/accounts/invite', ['invite' => ['email' => $invitedEmail]]);

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertNull($this->entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $invitedEmail]));
    }

    public function testFirstAdminAccessAtTenMinutesRequiresStepUp(): void
    {
        $account = $this->createAccount(roles: ['ROLE_ADMIN']);
        $this->signIn($account);
        $authenticatedAt = $this->clock->now()->getTimestamp();
        $this->clock->modify('+10 minutes');

        $this->client->request('GET', '/admin/accounts');

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame($authenticatedAt, $this->sessionState()['last_activity']);
    }

    public function testInvalidActivityCsrfAndStatusPollingDoNotRefreshIdleTimestamp(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $initialActivity = $this->sessionState()['last_activity'];
        $csrfToken = $this->challengeCsrfToken();
        $this->clock->modify('+5 minutes');

        $this->client->request('POST', '/account/reauthenticate/activity', ['_csrf_token' => 'invalid']);
        self::assertResponseStatusCodeSame(403);
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request('GET', '/account/reauthenticate/status');
        self::assertResponseIsSuccessful();
        self::assertSame($initialActivity, $this->sessionState()['last_activity']);

        $this->client->request(
            'POST',
            '/account/reauthenticate/activity',
            ['_csrf_token' => $csrfToken],
            server: [
                'HTTP_ORIGIN' => $this->client->getRequest()->getSchemeAndHttpHost(),
                'HTTP_SEC_FETCH_SITE' => 'same-origin',
            ],
        );
        self::assertResponseStatusCodeSame(204);
        self::assertSame($this->clock->now()->getTimestamp(), $this->sessionState()['last_activity']);
    }

    public function testStatusPollingDoesNotExtendSessionAndTenMinuteBoundaryStillBlocks(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $this->clock->modify('+9 minutes 59 seconds');

        $this->client->request('GET', '/account/reauthenticate/status');
        self::assertResponseIsSuccessful();

        $this->clock->modify('+1 second');
        $this->client->request('GET', '/account/profile');

        self::assertResponseRedirects('/account/reauthenticate', 303);
    }

    public function testWrongPasswordAndBothExistingRateLimitersFailClosed(): void
    {
        $account = $this->createAccount();
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $this->clock->modify('+10 minutes');
        $this->client->request('GET', '/account/profile');

        $this->client->request('POST', '/account/reauthenticate', [
            'password' => self::PASSWORD,
            '_csrf_token' => 'invalid',
        ]);
        self::assertResponseStatusCodeSame(403);
        $csrfToken = $this->challengeCsrfToken();
        $expiredState = $this->sessionState();

        $submittedPassword = 'incorrect password that must not be echoed';
        $this->submitChallenge($submittedPassword, $csrfToken);
        self::assertResponseStatusCodeSame(422);
        self::assertStringContainsString('text/html', (string) $this->client->getResponse()->headers->get('Content-Type'));
        self::assertStringNotContainsString($submittedPassword, (string) $this->client->getResponse()->getContent());
        self::assertSame($expiredState['last_activity'], $this->sessionState()['last_activity']);

        for ($attempt = 0; $attempt < 4; ++$attempt) {
            $this->submitChallenge('incorrect password', $csrfToken);
            self::assertResponseStatusCodeSame(422);
            self::assertSame($expiredState['last_activity'], $this->sessionState()['last_activity']);
        }

        $this->submitChallenge('incorrect password', $csrfToken);
        self::assertResponseStatusCodeSame(429);

        for ($attempt = 0; $attempt < 4; ++$attempt) {
            $this->resetLimiter('limiter.identity_mfa', (string) $accountId);
            $this->submitChallenge('incorrect password', $csrfToken);
            self::assertResponseStatusCodeSame(422);
        }

        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);
        $this->submitChallenge('incorrect password', $csrfToken);
        self::assertResponseStatusCodeSame(429);
        self::assertFalse($this->service(AccountReauthenticationService::class)->isFresh($account, $this->client->getRequest()->getSession()));
    }

    public function testPasswordlessAccountExposesUnavailableStateAndCannotStepUp(): void
    {
        $account = $this->createAccount(password: null);
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $this->clock->modify('+10 minutes');
        $this->client->request('GET', '/account/profile');
        self::assertResponseRedirects('/account/reauthenticate', 303);

        $this->client->request('GET', '/account/reauthenticate');
        self::assertResponseStatusCodeSame(503);
        self::assertStringContainsString('text/html', (string) $this->client->getResponse()->headers->get('Content-Type'));
        self::assertCount(0, $this->client->getCrawler()->filterXPath('//form[.//input[@name="password"]]'));
        $logoutForm = $this->client->getCrawler()->filter('form[method="post"][action="/logout"]');
        self::assertCount(1, $logoutForm);
        self::assertCount(1, $logoutForm->filter('input[name="_csrf_token"]'));
        $logoutCsrfToken = $logoutForm->filter('input[name="_csrf_token"]')->attr('value');
        self::assertIsString($logoutCsrfToken);
        self::assertNotSame('', $logoutCsrfToken);

        $csrfRequest = Request::create('/');
        $csrfRequest->setSession($this->client->getRequest()->getSession());
        $requestStack = $this->service(RequestStack::class);
        $requestStack->push($csrfRequest);
        try {
            $csrfToken = $this->service(CsrfTokenManagerInterface::class)
                ->getToken('account_reauthentication')
                ->getValue();
        } finally {
            $requestStack->pop();
        }
        $this->submitChallenge('arbitrary password', $csrfToken);

        self::assertResponseStatusCodeSame(503);
        self::assertFalse($this->service(AccountReauthenticationService::class)->isFresh($account, $this->client->getRequest()->getSession()));
    }

    public function testPasswordlessOwnerUsesPasskeyStepUpForSensitiveActionAndPasswordEnrollment(): void
    {
        $account = $this->createAccount(password: null);
        OrganizationAccountFixture::makeOwner($this->entityManager, $account, 'Passwordless Owner Organization');
        $webAuthn = $this->createStub(WebAuthnAuthentication::class);
        $webAuthn->method('isConfigured')->willReturn(true);
        $webAuthn->method('hasCredentials')->willReturn(true);
        $webAuthn->method('authenticationOptions')->willReturn(['challenge' => 'reauthentication-challenge']);
        $webAuthn->method('verifyAssertion')->willReturn(true);
        static::getContainer()->set(WebAuthnAuthentication::class, $webAuthn);
        $this->signIn($account);

        $crawler = $this->client->request('GET', '/admin/accounts/retention');
        self::assertResponseIsSuccessful();
        $csrfToken = $crawler->filter('form[action="/admin/accounts/retention/preview"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/admin/accounts/retention/preview', [
            '_csrf_token' => $csrfToken,
            'days' => '365',
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertFalse($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));

        $this->client->request('GET', '/account/security');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $crawler = $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        $passkey = $crawler->filter('[data-controller="webauthn"]');
        self::assertCount(1, $passkey);
        $reauthCsrfToken = $passkey->attr('data-webauthn-csrf-token-value');
        self::assertIsString($reauthCsrfToken);
        $this->resetLimiter('limiter.identity_mfa', 'webauthn:reauthenticate:'.$account->getId());

        $this->client->request('POST', '/account/reauthenticate/webauthn/options', server: [
            'HTTP_X_CSRF_TOKEN' => $reauthCsrfToken,
        ]);
        self::assertResponseIsSuccessful();
        self::assertSame('reauthentication-challenge', $this->responseJson()['challenge'] ?? null);

        $this->client->request(
            'POST',
            '/account/reauthenticate/webauthn/verify',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $reauthCsrfToken,
            ],
            content: '{"id":"verified-passkey-assertion"}',
        );
        self::assertResponseRedirects('/account/security', Response::HTTP_SEE_OTHER);
        self::assertTrue($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));

        $this->client->request('POST', '/admin/accounts/retention/preview', [
            '_csrf_token' => $csrfToken,
            'days' => '365',
        ]);
        self::assertResponseRedirects('/admin/accounts/retention', Response::HTTP_SEE_OTHER);

        $crawler = $this->client->request('GET', '/account/security');
        self::assertResponseIsSuccessful();
        self::assertCount(0, $crawler->filter('form[action="/account/security/password"] input[name="current_password"]'));
        $passwordCsrfToken = $crawler->filter('form[action="/account/security/password"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($passwordCsrfToken);
        $this->client->request('POST', '/account/security/password', [
            '_csrf_token' => $passwordCsrfToken,
            'new_password' => 'a fresh password for a social owner',
            'confirm_password' => 'a fresh password for a social owner',
        ]);

        self::assertResponseRedirects('/account/security', Response::HTTP_SEE_OTHER);
        $this->entityManager->clear();
        $persistedAccount = $this->entityManager->find(LocalAccount::class, $account->getId());
        self::assertInstanceOf(LocalAccount::class, $persistedAccount);
        self::assertTrue($this->service(UserPasswordHasherInterface::class)->isPasswordValid(
            $persistedAccount,
            'a fresh password for a social owner',
        ));
    }

    public function testStepUpBindsSecurityVersionAndRotatesSessionId(): void
    {
        $account = $this->createAccount();
        $this->signIn($account);
        $this->client->request('GET', '/account/profile');
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        $state['security_version'] = $account->getSecurityVersion() + 1;
        $session->set(AccountReauthenticationService::SESSION_KEY, $state);
        $session->save();

        $this->client->request('GET', '/account/profile');
        self::assertResponseRedirects('/account/reauthenticate', 303);
        $csrfToken = $this->challengeCsrfToken();
        $sessionBeforeStepUp = $this->client->getSession();
        self::assertNotNull($sessionBeforeStepUp);
        $oldSessionId = $sessionBeforeStepUp->getId();
        $this->submitChallenge(self::PASSWORD, $csrfToken);

        self::assertResponseRedirects('/account/profile', 303);
        $sessionAfterStepUp = $this->client->getSession();
        self::assertNotNull($sessionAfterStepUp);
        self::assertNotSame($oldSessionId, $sessionAfterStepUp->getId());
        $state = $this->sessionState();
        self::assertSame($account->getId(), $state['account_id']);
        self::assertSame($account->getSecurityVersion(), $state['security_version']);
        self::assertTrue($this->service(AccountReauthenticationService::class)->isFresh($account, $this->client->getRequest()->getSession()));
    }

    public function testMissingOrCorruptBindingRedirectsInsteadOfInitializingActivity(): void
    {
        $account = $this->createAccount();
        $account->setDisplayName('Original display name');
        $this->entityManager->flush();
        $this->signIn($account);
        $csrfToken = $this->profileCsrfToken();

        $session = $this->client->getSession();
        self::assertNotNull($session);
        $session->remove(AccountReauthenticationService::SESSION_KEY);
        $session->save();

        $this->client->request('GET', '/account/profile');

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertArrayNotHasKey(AccountReauthenticationService::SESSION_KEY, $this->client->getRequest()->getSession()->all());

        $this->postProfile('Must not be applied', $csrfToken);

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertArrayNotHasKey(AccountReauthenticationService::SESSION_KEY, $this->client->getRequest()->getSession()->all());

        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $corruptState = [
            'account_id' => $accountId + 1,
            'security_version' => $account->getSecurityVersion(),
            'reauthenticated_at' => $this->clock->now()->getTimestamp(),
            'last_activity' => $this->clock->now()->getTimestamp(),
        ];
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $session->set(AccountReauthenticationService::SESSION_KEY, $corruptState);
        $session->save();

        $this->client->request('GET', '/account/profile');

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame($corruptState, $this->client->getRequest()->getSession()->get(AccountReauthenticationService::SESSION_KEY));

        $corruptState['account_id'] = $accountId;
        $corruptState['last_activity'] = null;
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $session->set(AccountReauthenticationService::SESSION_KEY, $corruptState);
        $session->save();

        $this->postProfile('Must not be applied', $csrfToken);

        self::assertResponseRedirects('/account/reauthenticate', 303);
        self::assertSame('Original display name', $account->getDisplayName());
        self::assertSame($corruptState, $this->client->getRequest()->getSession()->get(AccountReauthenticationService::SESSION_KEY));
    }

    public function testAnonymousRequestDoesNotCreateActivityState(): void
    {
        $this->client->request('GET', '/account');

        self::assertResponseRedirects('/signin');
        self::assertArrayNotHasKey(
            AccountReauthenticationService::SESSION_KEY,
            $this->client->getRequest()->getSession()->all(),
        );
    }

    /** @param list<string> $roles */
    private function createAccount(?string $password = self::PASSWORD, array $roles = []): LocalAccount
    {
        $account = new LocalAccount(sprintf('reauth-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setRoles($roles);
        if ($password !== null) {
            $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($account, $password));
        }
        $this->entityManager->persist($account);
        $this->entityManager->flush();
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);

        return $account;
    }

    private function signIn(LocalAccount $account): void
    {
        $this->loginUser($this->client, $account);
    }

    private function challengeCsrfToken(): string
    {
        $this->client->request('GET', '/account/reauthenticate');
        $token = $this->client->getCrawler()
            ->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')
            ->attr('value');
        self::assertIsString($token);

        return $token;
    }

    private function submitChallenge(string $password, string $csrfToken): void
    {
        $this->client->request('POST', '/account/reauthenticate', [
            'password' => $password,
            '_csrf_token' => $csrfToken,
        ]);
    }

    private function refreshIdleActivity(string $csrfToken): void
    {
        $origin = $this->client->getRequest()->getSchemeAndHttpHost();
        $this->client->request('POST', '/account/reauthenticate/activity', [
            '_csrf_token' => $csrfToken,
        ], server: [
            'HTTP_ORIGIN' => $origin,
            'HTTP_SEC_FETCH_SITE' => 'same-origin',
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_NO_CONTENT);
    }

    private function profileCsrfToken(): string
    {
        $request = Request::create('/');
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $request->setSession($session);
        $requestStack = $this->service(RequestStack::class);
        $requestStack->push($request);
        try {
            $token = $this->service(CsrfTokenManagerInterface::class)->getToken('identity_profile')->getValue();
            $session->save();

            return $token;
        } finally {
            $requestStack->pop();
        }
    }

    private function csrfToken(string $tokenId): string
    {
        $request = Request::create('/');
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $request->setSession($session);
        $requestStack = $this->service(RequestStack::class);
        $requestStack->push($request);
        try {
            $token = $this->service(CsrfTokenManagerInterface::class)->getToken($tokenId)->getValue();
            $session->save();

            return $token;
        } finally {
            $requestStack->pop();
        }
    }

    private function configureGoogleProvider(): void
    {
        static::getContainer()->set(SocialProviderConfiguration::class, new SocialProviderConfiguration([
            'google' => [
                'enabled' => true,
                'client_id' => 'test-client-id',
                'client_secret' => 'test-client-secret',
            ],
        ]));

        $client = new OAuth2Client(
            new FakeOAuth2Provider(
                $this->createStub(ResourceOwnerInterface::class),
                'https://identity.example.test/login/social/google/callback',
            ),
            $this->service(RequestStack::class),
        );
        $registry = $this->createStub(ClientRegistry::class);
        $registry->method('getClient')->willReturnMap([['google', $client]]);
        static::getContainer()->set(ClientRegistry::class, $registry);
    }

    private function postProfile(string $displayName, string $csrfToken): void
    {
        $this->client->request('POST', '/account', [
            'form' => ['display_name' => $displayName, '_token' => $csrfToken],
        ]);
    }

    /** @param array<string, int|string> $parameters */
    private function postTestClockFixture(array $parameters, ?string $origin = null): void
    {
        $origin ??= $this->client->getRequest()->getSchemeAndHttpHost();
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

    /** @return array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int} */
    private function sessionState(): array
    {
        $state = $this->client->getRequest()->getSession()->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertIsInt($state['account_id'] ?? null);
        self::assertIsInt($state['security_version'] ?? null);
        self::assertIsInt($state['reauthenticated_at'] ?? null);
        self::assertIsInt($state['last_activity'] ?? null);
        self::assertTrue(!array_key_exists('step_up_at', $state) || is_int($state['step_up_at']));

        /* @var array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int} $state */
        return $state;
    }

    private function resetLimiter(string $serviceId, string $key): void
    {
        $limiter = static::getContainer()->get($serviceId);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($key)->reset();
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
