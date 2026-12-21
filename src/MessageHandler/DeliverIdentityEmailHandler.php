<?php

declare(strict_types=1);

namespace App\MessageHandler;

use App\Identity\IdentityAuditLogger;
use App\Identity\SecretCipher;
use App\Message\DeliverIdentityEmail;
use Symfony\Component\Mailer\Exception\TransportExceptionInterface;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use UnexpectedValueException;

#[AsMessageHandler]
final readonly class DeliverIdentityEmailHandler
{
    public function __construct(
        private MailerInterface $mailer,
        private SecretCipher $cipher,
        private IdentityAuditLogger $audit,
    ) {
    }

    public function __invoke(DeliverIdentityEmail $message): void
    {
        $payload = $this->payload($this->cipher->decrypt($message->ciphertext));
        $email = (new Email())
            ->from($payload['from'])
            ->to($payload['to'])
            ->subject($payload['subject'])
            ->html($payload['html'])
            ->text($payload['text']);

        try {
            $this->mailer->send($email);
        } catch (TransportExceptionInterface $exception) {
            $this->audit->record('identity.email_delivery_failed');
            throw $exception;
        }
    }

    /**
     * @return array{to: Address, from: Address, subject: non-empty-string, html: non-empty-string, text: non-empty-string}
     */
    private function payload(string $plaintext): array
    {
        $payload = json_decode($plaintext, true, flags: JSON_THROW_ON_ERROR);
        $fields = ['to', 'from', 'subject', 'html', 'text'];

        if (!is_array($payload)
            || array_is_list($payload)
            || count($payload) !== count($fields)
            || array_diff($fields, array_keys($payload)) !== []) {
            throw new UnexpectedValueException('Invalid identity email payload.');
        }

        foreach ($fields as $field) {
            if (!is_string($payload[$field]) || trim($payload[$field]) === '') {
                throw new UnexpectedValueException('Invalid identity email payload.');
            }
        }

        if (strlen($payload['to']) > 254
            || strlen($payload['from']) > 254
            || strlen($payload['subject']) > 998
            || strlen($payload['html']) > 65536
            || strlen($payload['text']) > 32768) {
            throw new UnexpectedValueException('Invalid identity email payload.');
        }

        return [
            'to' => new Address($payload['to']),
            'from' => new Address($payload['from']),
            'subject' => $payload['subject'],
            'html' => $payload['html'],
            'text' => $payload['text'],
        ];
    }
}