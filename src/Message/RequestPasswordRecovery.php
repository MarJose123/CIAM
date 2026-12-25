<?php

declare(strict_types=1);

namespace App\Message;

final readonly class RequestPasswordRecovery
{
    public function __construct(
        public string $encryptedEmail,
        public \DateTimeImmutable $requestedAt,
    ) {
    }
}
