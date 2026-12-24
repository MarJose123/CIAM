<?php

declare(strict_types=1);

namespace App\Message;

final readonly class DeliverIdentityEmail
{
    public function __construct(
        public string $ciphertext,
    ) {
    }
}
