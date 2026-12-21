<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Identity\IdentityAuditLogger;
use App\Identity\IdentityEmailRenderer;
use App\Identity\IdentityMailer;
use App\Identity\SecretCipher;
use App\Message\DeliverIdentityEmail;
use App\MessageHandler\DeliverIdentityEmailHandler;
use DateTimeImmutable;
use Defuse\Crypto\Key;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use UnexpectedValueException;
use Twig\Environment;
use Twig\Loader\FilesystemLoader;

final class IdentityEmailDeliveryTest extends TestCase
{
    /** @param 'verification'|'invitation'|'recovery' $variant */
    #[DataProvider('emailVariants')]
    public function testIdentityMailerQueuesOnlyEncryptedAndRenderedEmailContents(
        string $variant,
        string $route,
        string $subject,
        string $buttonLabel,
        string $purpose,
        string $token,
    ): void
    {
        $cipher = $this->cipher();
        $email = 'identity-recipient@example.test';
        $queuedMessage = null;
        $messageBus = $this->createMock(MessageBusInterface::class);
        $messageBus->expects(self::once())
            ->method('dispatch')
            ->willReturnCallback(static function (object $message, array $stamps = []) use (&$queuedMessage): Envelope {
                $queuedMessage = $message;

                return new Envelope($message, $stamps);
            });
        $urls = $this->createMock(UrlGeneratorInterface::class);
        $urls->expects(self::once())
            ->method('generate')
            ->with($route, ['token' => $token], UrlGeneratorInterface::ABSOLUTE_PATH)
            ->willReturn('/identity/'.$token.'?source=email&label=<svg title="safe">');

        $identityMailer = new IdentityMailer(
            $messageBus,
            $cipher,
            $urls,
            $this->emailRenderer(),
            'no-reply@example.test',
            'https://identity.example.test',
            'test',
        );

        $send = match ($variant) {
            'verification' => $identityMailer->sendVerification(...),
            'invitation' => $identityMailer->sendInvitation(...),
            'recovery' => $identityMailer->sendRecovery(...),
        };
        $send(new LocalAccount($email), $token);

        self::assertInstanceOf(DeliverIdentityEmail::class, $queuedMessage);
        $serializedMessage = serialize($queuedMessage);
        self::assertStringNotContainsString($email, $serializedMessage);
        self::assertStringNotContainsString($token, $serializedMessage);
        $payload = json_decode($cipher->decrypt($queuedMessage->ciphertext), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        self::assertSame(['to', 'from', 'subject', 'html', 'text'], array_keys($payload));
        self::assertSame($email, $payload['to']);
        self::assertSame('no-reply@example.test', $payload['from']);
        self::assertSame($subject, $payload['subject']);

        $url = sprintf('https://identity.example.test/identity/%s?source=email&label=<svg title="safe">', $token);
        $escapedUrl = htmlspecialchars($url, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        self::assertIsString($payload['html']);
        self::assertStringContainsString('href="'.$escapedUrl.'"', $payload['html']);
        self::assertStringContainsString($buttonLabel, $payload['html']);
        self::assertStringContainsString($purpose, $payload['html']);
        self::assertStringNotContainsString('<svg', $payload['html']);
        self::assertIsString($payload['text']);
        self::assertStringContainsString($url, $payload['text']);
        self::assertStringContainsString($purpose, $payload['text']);
    }

    /**
     * @return iterable<string, array{'verification'|'invitation'|'recovery', string, string, string, string, string}>
     */
    public static function emailVariants(): iterable
    {
        yield 'verification' => [
            'verification',
            'browser_identity_verify',
            'Verify your identity-provider email address',
            'Verify email address',
            'This link is for verifying your email. If you did not create an account, you can ignore this message.',
            str_repeat('a', 64),
        ];
        yield 'invitation' => [
            'invitation',
            'browser_identity_invitation_accept',
            'You have been invited to the identity provider',
            'Accept invitation',
            'If you were not expecting an invitation, do not use this link and contact your administrator.',
            str_repeat('b', 64),
        ];
        yield 'recovery' => [
            'recovery',
            'browser_identity_recovery_reset',
            'Reset your identity-provider password',
            'Reset password',
            'If you did not request a reset, ignore this message. Your password will remain unchanged.',
            str_repeat('c', 64),
        ];
    }

    public function testIdentityMailerRejectsNonHttpsProductionOrigin(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new IdentityMailer(
            $this->createStub(MessageBusInterface::class),
            $this->cipher(),
            $this->createStub(UrlGeneratorInterface::class),
            $this->emailRenderer(),
            'no-reply@example.test',
            'http://identity.example.test',
            'prod',
        );
    }

    public function testEmailRendererRejectsUnknownTemplateNames(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->emailRenderer()->render('../identity/login', 'https://identity.example.test/link');
    }

    public function testDeliveryHandlerDecryptsAndSendsValidatedEmail(): void
    {
        $cipher = $this->cipher();
        $message = $this->message($cipher);
        $mailer = $this->createMock(MailerInterface::class);
        $html = '<p>A private token: '.str_repeat('b', 64).'</p>';
        $text = 'A private token: '.str_repeat('b', 64);
        $mailer->expects(self::once())
            ->method('send')
            ->with(self::callback(static fn (RawMessage $message): bool => $message instanceof Email
                && array_map(static fn (Address $address): string => $address->getAddress(), $message->getTo()) === ['person@example.test']
                && array_map(static fn (Address $address): string => $address->getAddress(), $message->getFrom()) === ['no-reply@example.test']
                && $message->getSubject() === 'A test identity message'
                && $message->getHtmlBody() === $html
                && $message->getTextBody() === $text
                && str_contains($message->toString(), 'multipart/alternative;')));
        $audit = $this->auditLogger(
            $this->createStub(EntityManagerInterface::class),
            $this->createStub(ClockInterface::class),
        );

        (new DeliverIdentityEmailHandler($mailer, $cipher, $audit))($message);
    }

    public function testDeliveryHandlerAuditsGenericFailureAndRethrowsForRetry(): void
    {
        $cipher = $this->cipher();
        $mailer = $this->createMock(MailerInterface::class);
        $exception = new TransportException('temporary transport failure');
        $mailer->expects(self::once())->method('send')->willThrowException($exception);

        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::once())
            ->method('persist')
            ->with(self::callback(static fn (object $event): bool => $event instanceof IdentityAuditEvent
                && $event->getEventType() === 'identity.email_delivery_failed'
                && $event->getAccount() === null));
        $entityManager->expects(self::once())->method('flush');
        $clock = $this->createMock(ClockInterface::class);
        $clock->expects(self::once())->method('now')->willReturn(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));

        $this->expectExceptionObject($exception);
        (new DeliverIdentityEmailHandler($mailer, $cipher, $this->auditLogger($entityManager, $clock)))($this->message($cipher));
    }

    public function testDeliveryHandlerRejectsUnexpectedPayloadFields(): void
    {
        $cipher = $this->cipher();
        $message = new DeliverIdentityEmail($cipher->encrypt(json_encode([
            'to' => 'person@example.test',
            'from' => 'no-reply@example.test',
            'subject' => 'A test identity message',
            'html' => '<p>A message body</p>',
            'text' => 'A message body',
            'extra' => 'not allowed',
        ], JSON_THROW_ON_ERROR)));
        $mailer = $this->createMock(MailerInterface::class);
        $mailer->expects(self::never())->method('send');
        $audit = $this->auditLogger(
            $this->createStub(EntityManagerInterface::class),
            $this->createStub(ClockInterface::class),
        );

        $this->expectException(UnexpectedValueException::class);
        (new DeliverIdentityEmailHandler($mailer, $cipher, $audit))($message);
    }

    /** @param 'html'|'text' $field */
    #[DataProvider('oversizedEmailContents')]
    public function testDeliveryHandlerRejectsOversizedHtmlAndText(string $field, int $maximumLength): void
    {
        $cipher = $this->cipher();
        $content = str_repeat('x', $maximumLength + 1);
        $message = match ($field) {
            'html' => $this->message($cipher, html: $content),
            'text' => $this->message($cipher, text: $content),
        };
        $mailer = $this->createMock(MailerInterface::class);
        $mailer->expects(self::never())->method('send');

        $this->expectException(UnexpectedValueException::class);
        (new DeliverIdentityEmailHandler(
            $mailer,
            $cipher,
            $this->auditLogger(
                $this->createStub(EntityManagerInterface::class),
                $this->createStub(ClockInterface::class),
            ),
        ))($message);
    }

    /**
     * @return iterable<string, array{'html'|'text', int}>
     */
    public static function oversizedEmailContents(): iterable
    {
        yield 'HTML' => ['html', 65536];
        yield 'text' => ['text', 32768];
    }

    private function cipher(): SecretCipher
    {
        return new SecretCipher(Key::createNewRandomKey()->saveToAsciiSafeString());
    }

    private function message(
        SecretCipher $cipher,
        ?string $html = null,
        ?string $text = null,
    ): DeliverIdentityEmail
    {
        $html ??= '<p>A private token: '.str_repeat('b', 64).'</p>';
        $text ??= 'A private token: '.str_repeat('b', 64);

        return new DeliverIdentityEmail($cipher->encrypt(json_encode([
            'to' => 'person@example.test',
            'from' => 'no-reply@example.test',
            'subject' => 'A test identity message',
            'html' => $html,
            'text' => $text,
        ], JSON_THROW_ON_ERROR)));
    }

    private function emailRenderer(): IdentityEmailRenderer
    {
        return new IdentityEmailRenderer(
            new Environment(
                new FilesystemLoader(dirname(__DIR__, 3).'/templates'),
                ['autoescape' => 'name'],
            ),
        );
    }

    private function auditLogger(EntityManagerInterface $entityManager, ClockInterface $clock): IdentityAuditLogger
    {
        return new IdentityAuditLogger(
            $entityManager,
            $clock,
            $this->createStub(RateLimiterFactoryInterface::class),
            $this->createStub(RateLimiterFactoryInterface::class),
        );
    }
}