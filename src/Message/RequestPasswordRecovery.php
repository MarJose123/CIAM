<?php

declare(strict_types=1);

namespace App\Message;

use DateTimeImmutable;

final readonly class RequestPasswordRecovery
{
    public function __construct(
        public string $encryptedEmail,
        public DateTimeImmutable $requestedAt,
    ) {
    }
}