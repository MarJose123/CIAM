<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class PendingSocialRegistration
{
    public function __construct(
        public SocialProvider $provider,
        public string $subject,
        public string $email,
        public ?string $givenName,
        public ?string $familyName,
    ) {
    }
}
