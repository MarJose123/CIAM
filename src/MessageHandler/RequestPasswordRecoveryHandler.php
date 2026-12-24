<?php

declare(strict_types=1);

namespace App\MessageHandler;

use App\Identity\AccountRecoveryService;
use App\Identity\SecretCipher;
use App\Message\RequestPasswordRecovery;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

#[AsMessageHandler]
final readonly class RequestPasswordRecoveryHandler
{
    public function __construct(
        private AccountRecoveryService $recovery,
        private SecretCipher $cipher,
    ) {
    }

    public function __invoke(RequestPasswordRecovery $message): void
    {
        $this->recovery->request($this->cipher->decrypt($message->encryptedEmail), $message->requestedAt);
    }
}
