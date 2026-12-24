<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class SocialProviderProfile
{
    public function __construct(
        public string $subject,
        public ?string $email,
        public ?string $givenName = null,
        public ?string $familyName = null,
    ) {
    }
}
