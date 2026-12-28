<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\IdentityToken;
use App\Entity\LocalAccount;
use App\Identity\AccountState;
use App\Identity\IdentityTokenManager;
use App\Identity\LegalPolicy;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\SecretCipher;
use App\Identity\TokenPurpose;
use App\Message\DeliverIdentityEmail;
use App\Message\RequestPasswordRecovery;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Messenger\Stamp\DelayStamp;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Workflow\Registry;

final class IdentityApiTest extends WebTestCase
{
    private KernelBrowser $client;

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
    }

    public function testUnsupportedRecoveryContentTypeDoesNotConsumeIpQuota(): void
    {
        $remoteAddress = '198.51.100.40';
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $limiter = static::getContainer()->get('limiter.identity_recovery');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($remoteAddress)->reset();

        $this->client->request(
            'POST',
            '/api/identity/recovery',
            server: ['CONTENT_TYPE' => 'text/plain'],
            content: json_encode(['email' => 'unsupported@example.test'], JSON_THROW_ON_ERROR),
        );

        self::assertSame(415, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'Unsupported media type.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );

        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        self::assertCount(0, $transport->getSent());

        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $this->client->request(
                'POST',
                '/api/identity/recovery',
                server: ['CONTENT_TYPE' => 'Application/Json; charset=UTF-8'],
                content: json_encode(['email' => sprintf('valid-%d@example.test', $attempt)], JSON_THROW_ON_ERROR),
            );

            self::assertSame(202, $this->client->getResponse()->getStatusCode());
        }

        $this->client->jsonRequest('POST', '/api/identity/recovery', ['email' => 'quota-exhausted@example.test']);
        self::assertSame(429, $this->client->getResponse()->getStatusCode());
    }

    public function testRecipientQuotaQueuesOneDelayedRecoveryAndReturnsGenericAcceptedResponse(): void
    {
        $email = sprintf('recovery-continuation-%s@example.test', bin2hex(random_bytes(6)));
        $responseBodies = [];
        $ipLimiter = static::getContainer()->get('limiter.identity_recovery');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ipLimiter);
        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $transport->reset();
        $sentMessages = [];

        for ($attempt = 0; $attempt < 8; ++$attempt) {
            $remoteAddress = sprintf('198.51.100.%d', $attempt + 80);
            $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
            $ipLimiter->create($remoteAddress)->reset();
            $this->client->jsonRequest('POST', '/api/identity/recovery', ['email' => $email]);

            self::assertSame(202, $this->client->getResponse()->getStatusCode());
            $responseBody = $this->client->getResponse()->getContent();
            self::assertIsString($responseBody);
            $responseBodies[] = $responseBody;
            $sent = $transport->getSent();
            self::assertCount($attempt < 6 ? 1 : 0, $sent);
            if ($sent !== []) {
                $sentMessages[] = $sent[0];
            }
        }

        self::assertSame(array_fill(0, 8, $responseBodies[0]), $responseBodies);
        self::assertCount(6, $sentMessages);

        foreach (array_slice($sentMessages, 0, 5) as $message) {
            self::assertInstanceOf(RequestPasswordRecovery::class, $message->getMessage());
            self::assertNull($message->last(DelayStamp::class));
        }

        self::assertInstanceOf(RequestPasswordRecovery::class, $sentMessages[5]->getMessage());
        $delayStamp = $sentMessages[5]->last(DelayStamp::class);
        self::assertInstanceOf(DelayStamp::class, $delayStamp);
        self::assertSame(3_600_000, $delayStamp->getDelay());
    }

    public function testRecoveryRequestIsNonEnumerating(): void
    {
        $entityManager = $this->service(EntityManagerInterface::class);
        $hasher = $this->service(UserPasswordHasherInterface::class);
        $account = new LocalAccount('known@example.test');
        OrganizationAccountFixture::assignToDefault($entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->setPasswordHash($hasher->hashPassword($account, 'known account password'));
        $entityManager->persist($account);
        $entityManager->flush();

        $this->client->jsonRequest('POST', '/api/identity/recovery', ['email' => 'known@example.test']);
        $knownResponse = $this->client->getResponse();
        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $messages = $transport->getSent();
        self::assertCount(1, $messages);

        $knownMessage = $messages[0]->getMessage();
        self::assertInstanceOf(RequestPasswordRecovery::class, $knownMessage);
        self::assertNotSame('known@example.test', $knownMessage->encryptedEmail);
        self::assertStringNotContainsString('known@example.test', serialize($knownMessage));
        self::assertSame('known@example.test', $this->service(SecretCipher::class)->decrypt($knownMessage->encryptedEmail));

        $this->client->jsonRequest('POST', '/api/identity/recovery', ['email' => 'unknown@example.test']);
        $unknownResponse = $this->client->getResponse();
        self::assertSame(202, $knownResponse->getStatusCode());
        self::assertSame($knownResponse->getStatusCode(), $unknownResponse->getStatusCode());
        self::assertSame($knownResponse->getContent(), $unknownResponse->getContent());

        $messages = $transport->getSent();
        self::assertCount(1, $messages);
        $unknownMessage = $messages[0]->getMessage();
        self::assertInstanceOf(RequestPasswordRecovery::class, $unknownMessage);
        self::assertNotSame('unknown@example.test', $unknownMessage->encryptedEmail);
        self::assertStringNotContainsString('unknown@example.test', serialize($unknownMessage));
        self::assertSame('unknown@example.test', $this->service(SecretCipher::class)->decrypt($unknownMessage->encryptedEmail));
        self::assertSame(0, $entityManager->getRepository(IdentityToken::class)->count([]));
    }

    public function testSignupStaysInDefaultOrganizationUntilVerificationPromotesTheOwner(): void
    {
        $email = sprintf('signup-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long signup password';
        $remoteAddress = '198.51.100.111';
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($remoteAddress)->reset();

        $this->client->jsonRequest('POST', '/api/identity/signup', $this->signupPayload($email, $password));

        self::assertSame(202, $this->client->getResponse()->getStatusCode());
        $transport = static::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $messages = $transport->getSent();
        self::assertCount(1, $messages);
        $queuedMessage = $messages[0]->getMessage();
        self::assertInstanceOf(DeliverIdentityEmail::class, $queuedMessage);

        $serializedMessage = serialize($queuedMessage);
        self::assertStringNotContainsString($email, $serializedMessage);
        self::assertStringNotContainsString($password, $serializedMessage);

        $payload = json_decode($this->service(SecretCipher::class)->decrypt($queuedMessage->ciphertext), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        self::assertSame($email, $payload['to'] ?? null);
        $html = $payload['html'] ?? null;
        $text = $payload['text'] ?? null;
        self::assertIsString($html);
        self::assertIsString($text);
        self::assertSame(1, preg_match('/\b([a-f0-9]{64})\b/', $text, $matches));
        $token = $matches[1] ?? null;
        self::assertIsString($token);
        self::assertStringContainsString($token, $html);
        self::assertStringNotContainsString($token, $serializedMessage);

        $account = $this->service(EntityManagerInterface::class)->getRepository(LocalAccount::class)->findOneBy(['email' => $email]);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame('Example', $account->getGivenName());
        self::assertSame('Account', $account->getFamilyName());
        self::assertSame('Example Account', $account->getDisplayName());
        self::assertNull($account->getOrganizationOrNull());
        $consent = $this->service(EntityManagerInterface::class)->getRepository(AccountLegalConsent::class)->findOneBy(['account' => $account]);
        self::assertInstanceOf(AccountLegalConsent::class, $consent);
        self::assertNull($consent->getOrganization());
        self::assertSame(hash('sha256', 'https://terms.example.test/policy'), $consent->getTermsPolicyIdentifier());
        self::assertSame('url-derived', $consent->getTermsPolicyVersion());
        self::assertSame(hash('sha256', 'https://privacy.example.test/policy'), $consent->getPrivacyPolicyIdentifier());
        self::assertSame('url-derived', $consent->getPrivacyPolicyVersion());
        $now = $this->service(\Psr\Clock\ClockInterface::class)->now();
        self::assertEqualsWithDelta($now->getTimestamp(), $consent->getTermsAcceptedAt()->getTimestamp(), 5.0);
        self::assertEqualsWithDelta($now->getTimestamp(), $consent->getPrivacyAcceptedAt()->getTimestamp(), 5.0);

        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->client->jsonRequest('POST', '/api/identity/verify-email', ['token' => $token]);
        self::assertResponseIsSuccessful();

        $entityManager = $this->service(EntityManagerInterface::class);
        $entityManager->clear();
        $verifiedAccount = $entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $verifiedAccount);
        self::assertSame(AccountState::Active, $verifiedAccount->getState());
        $ownerOrganization = $verifiedAccount->getOrganization();
        self::assertSame('Account', $ownerOrganization->getName());
        self::assertFalse($ownerOrganization->isDefault());
        self::assertSame($accountId, $ownerOrganization->getOwnerAccount()->getId());
        self::assertSame($ownerOrganization->getId(), $entityManager->getRepository(AccountLegalConsent::class)
            ->findOneBy(['account' => $verifiedAccount])?->getOrganization()?->getId());
    }

    public function testRecoveryRecipientRateLimitSpansSourceIps(): void
    {
        $email = sprintf('recipient-%s@example.test', bin2hex(random_bytes(6)));

        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $this->client->setServerParameter('REMOTE_ADDR', sprintf('198.51.100.%d', 30 + $attempt));
            $this->client->jsonRequest('POST', '/api/identity/recovery', [
                'email' => $attempt === 0 ? strtoupper($email) : $email,
            ]);

            self::assertSame(202, $this->client->getResponse()->getStatusCode());
        }

        $this->client->setServerParameter('REMOTE_ADDR', '198.51.100.35');
        $this->client->jsonRequest('POST', '/api/identity/recovery', ['email' => $email]);

        self::assertSame(202, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'If an eligible account exists, recovery instructions will be sent.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testSignupRateLimitReturnsGenericResponse(): void
    {
        $this->client->setServerParameter('REMOTE_ADDR', '198.51.100.29');
        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create('198.51.100.29')->reset();

        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $this->client->jsonRequest(
                'POST',
                '/api/identity/signup',
                $this->signupPayload(sprintf('rate-limit-%d@example.test', $attempt), 'a sufficiently long password'),
            );
            self::assertSame(202, $this->client->getResponse()->getStatusCode());
        }

        $this->client->jsonRequest(
            'POST',
            '/api/identity/signup',
            $this->signupPayload('rate-limit-final@example.test', 'a sufficiently long password'),
        );
        self::assertSame(429, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'Please try again later.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testMalformedSignupPayloadIsRejected(): void
    {
        $this->client->jsonRequest('POST', '/api/identity/signup', ['email' => 'not-an-email', 'password' => 'short']);

        self::assertResponseStatusCodeSame(400);
        self::assertSame(
            ['message' => 'Invalid request.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testSignupRejectsMissingOrWhitespaceFamilyName(): void
    {
        $email = sprintf('signup-family-name-%s@example.test', bin2hex(random_bytes(6)));
        $remoteAddress = sprintf('198.51.100.%d', random_int(10, 200));
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($remoteAddress)->reset();

        $payload = $this->signupPayload($email, 'a sufficiently long password');
        unset($payload['family_name']);
        $this->client->jsonRequest('POST', '/api/identity/signup', $payload);
        self::assertResponseStatusCodeSame(400);

        $payload['family_name'] = '   ';
        $this->client->jsonRequest('POST', '/api/identity/signup', $payload);
        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->service(EntityManagerInterface::class)
            ->getRepository(LocalAccount::class)
            ->findOneBy(['email' => $email]));
    }

    public function testSignupRejectsMissingUncheckedAndStaleConsent(): void
    {
        $remoteAddress = '198.51.100.221';
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($remoteAddress)->reset();
        $email = sprintf('consent-rejection-%s@example.test', bin2hex(random_bytes(6)));

        $missingName = $this->signupPayload($email, 'a sufficiently long password');
        unset($missingName['given_name']);
        $this->client->jsonRequest('POST', '/api/identity/signup', $missingName);
        self::assertResponseStatusCodeSame(400);

        $missingConsent = [
            'email' => $email,
            'password' => 'a sufficiently long password',
            'given_name' => 'Example',
            'family_name' => 'Account',
        ];
        $this->client->jsonRequest('POST', '/api/identity/signup', $missingConsent);
        self::assertResponseStatusCodeSame(400);

        $unchecked = $this->signupPayload($email, 'a sufficiently long password');
        $unchecked['privacy_accepted'] = false;
        $this->client->jsonRequest('POST', '/api/identity/signup', $unchecked);
        self::assertSame(400, $this->client->getResponse()->getStatusCode());

        $stale = $this->signupPayload($email, 'a sufficiently long password');
        $stale['terms_policy_url'] = 'https://terms.example.test/old-policy';
        $this->client->jsonRequest('POST', '/api/identity/signup', $stale);
        self::assertResponseStatusCodeSame(400);
        self::assertNull($this->service(EntityManagerInterface::class)
            ->getRepository(LocalAccount::class)
            ->findOneBy(['email' => $email]));
        self::assertSame(0, $this->service(EntityManagerInterface::class)
            ->getRepository(AccountLegalConsent::class)
            ->count([]));
    }

    public function testJsonSignupFailsClosedWithoutConfiguredPoliciesOrAcknowledgement(): void
    {
        $email = sprintf('policy-unavailable-%s@example.test', bin2hex(random_bytes(6)));
        $password = 'a sufficiently long password';
        $remoteAddress = '198.51.100.222';
        $this->client->setServerParameter('REMOTE_ADDR', $remoteAddress);
        $limiter = static::getContainer()->get('limiter.identity_signup');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($remoteAddress)->reset();
        static::getContainer()->set(LegalPolicyConfiguration::class, new LegalPolicyConfiguration('', ''));

        $invalidPayload = [
            'email' => 'not-an-email',
            'password' => $password,
            'given_name' => 'Example',
            'family_name' => 'Account',
        ];
        $this->client->jsonRequest('POST', '/api/identity/signup', $invalidPayload);
        self::assertResponseStatusCodeSame(400);

        $payload = [
            'email' => $email,
            'password' => $password,
            'given_name' => 'Example',
            'family_name' => 'Account',
        ];
        $this->client->jsonRequest('POST', '/api/identity/signup', $payload);

        $responseContent = (string) $this->client->getResponse()->getContent();
        self::assertSame(202, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'If the account can be registered, instructions will be sent.'],
            json_decode($responseContent, true, flags: JSON_THROW_ON_ERROR),
        );

        $this->client->jsonRequest('POST', '/api/identity/signup', $payload);
        self::assertSame(202, $this->client->getResponse()->getStatusCode());
        self::assertSame($responseContent, $this->client->getResponse()->getContent());

        $entityManager = $this->service(EntityManagerInterface::class);
        $account = $entityManager->getRepository(LocalAccount::class)->findOneBy(['email' => $email]);
        self::assertNull($account);
        self::assertSame(0, $entityManager->getRepository(AccountLegalConsent::class)->count([]));
    }

    public function testInvitationRejectsStaleConsentWithoutConsumingToken(): void
    {
        $entityManager = $this->service(EntityManagerInterface::class);
        $inviter = new LocalAccount(sprintf('api-inviter-%s@example.test', bin2hex(random_bytes(6))));
        $inviterOrganization = OrganizationAccountFixture::makeOwner($entityManager, $inviter, 'Inviter Organization');
        $account = new LocalAccount(sprintf('api-invitation-%s@example.test', bin2hex(random_bytes(6))));
        $account->assignOrganization($inviterOrganization);
        $this->service(Registry::class)->get($account, 'identity_account')->apply($account, 'admin_invite');
        $entityManager->persist($account);
        $entityManager->flush();
        $tokens = $this->service(IdentityTokenManager::class);
        $clock = $this->service(\Psr\Clock\ClockInterface::class);
        $token = $tokens->issue($account, TokenPurpose::Invitation, $clock->now()->modify('+1 hour'));
        $entityManager->flush();
        $payload = $this->consentPayload() + [
            'token' => $token,
            'password' => 'a sufficiently long invitation password',
            'given_name' => 'Invited',
            'family_name' => 'Account',
        ];
        $payload['terms_policy_url'] = 'https://terms.example.test/old-policy';

        $this->client->jsonRequest('POST', '/api/identity/invitations/accept', $payload);
        self::assertSame(400, $this->client->getResponse()->getStatusCode());
        self::assertCount(1, $entityManager->getRepository(IdentityToken::class)->findBy([
            'account' => $account,
            'consumedAt' => null,
        ]));
        self::assertFalse($account->isActive());

        $payload['terms_policy_url'] = 'https://terms.example.test/policy';
        $this->client->jsonRequest('POST', '/api/identity/invitations/accept', $payload);
        self::assertSame(200, $this->client->getResponse()->getStatusCode());
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $entityManager = $this->service(EntityManagerInterface::class);
        $entityManager->clear();
        $account = $entityManager->find(LocalAccount::class, $accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertTrue($account->isActive());
        self::assertSame('Invited', $account->getGivenName());
        self::assertSame('Account', $account->getFamilyName());
        self::assertSame($inviterOrganization->getId(), $account->getOrganization()->getId());
        self::assertSame($inviter->getId(), $account->getOrganization()->getOwnerAccount()->getId());
        self::assertInstanceOf(AccountLegalConsent::class, $entityManager->getRepository(AccountLegalConsent::class)->findOneBy(['account' => $account]));
    }

    public function testSecurityHeadersAreAppliedAndCrossOriginAccessIsNotAllowed(): void
    {
        $this->client->request('GET', '/', server: ['HTTP_ORIGIN' => 'https://attacker.example']);

        $response = $this->client->getResponse();
        self::assertSame("default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'sha256-WAyOw4V+FqDc35lQPyRADLBWbuNK8ahvYEaQIYF1+Ps='; img-src 'self' data:; font-src 'self'; connect-src 'self'", $response->headers->get('Content-Security-Policy'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertSame('DENY', $response->headers->get('X-Frame-Options'));
        self::assertSame('no-referrer', $response->headers->get('Referrer-Policy'));
        self::assertSame('camera=(), microphone=(), geolocation=(), payment=(), usb=()', $response->headers->get('Permissions-Policy'));
        self::assertNull($response->headers->get('Access-Control-Allow-Origin'));
        self::assertNull($response->headers->get('Strict-Transport-Security'));
    }

    public function testUntrustedHostIsRejected(): void
    {
        $this->client->setServerParameter('HTTP_HOST', 'attacker.example');
        $this->client->request('GET', '/');

        self::assertSame(400, $this->client->getResponse()->getStatusCode());
    }

    public function testJsonPayloadExceedingSizeLimitIsRejected(): void
    {
        $content = json_encode([
            'token' => str_repeat('a', 64),
            'padding' => str_repeat('x', 16384),
        ], JSON_THROW_ON_ERROR);
        $this->client->request(
            'POST',
            '/api/identity/verify-email',
            server: ['CONTENT_TYPE' => 'application/json'],
            content: $content,
        );

        self::assertSame(413, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'Request body too large.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testJsonPayloadAtSizeLimitIsReadWithoutOverflow(): void
    {
        $prefix = '{"token":"'.str_repeat('a', 64).'","padding":"';
        $suffix = '"}';
        $content = $prefix.str_repeat('x', 16384 - strlen($prefix) - strlen($suffix)).$suffix;
        self::assertSame(16384, strlen($content));

        $this->client->request(
            'POST',
            '/api/identity/verify-email',
            server: ['CONTENT_TYPE' => 'application/json'],
            content: $content,
        );

        self::assertSame(200, $this->client->getResponse()->getStatusCode());
    }

    public function testOversizedContentLengthIsRejectedBeforeJsonParsing(): void
    {
        $this->client->request(
            'POST',
            '/api/identity/verify-email',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'CONTENT_LENGTH' => '16385',
            ],
            content: '{',
        );

        self::assertSame(413, $this->client->getResponse()->getStatusCode());
        self::assertSame(
            ['message' => 'Request body too large.'],
            json_decode((string) $this->client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR),
        );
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

    /** @return array<string, bool|string> */
    private function signupPayload(string $email, string $password): array
    {
        return $this->consentPayload() + [
            'email' => $email,
            'password' => $password,
            'given_name' => 'Example',
            'family_name' => 'Account',
        ];
    }

    /** @return array<string, bool|string> */
    private function consentPayload(): array
    {
        $policies = $this->service(LegalPolicyConfiguration::class);
        self::assertInstanceOf(LegalPolicyConfiguration::class, $policies);
        $terms = $policies->terms();
        $privacy = $policies->privacy();
        self::assertInstanceOf(LegalPolicy::class, $terms);
        self::assertInstanceOf(LegalPolicy::class, $privacy);

        return [
            'terms_accepted' => true,
            'terms_policy_url' => $terms->url,
            'privacy_accepted' => true,
            'privacy_policy_url' => $privacy->url,
        ];
    }
}
