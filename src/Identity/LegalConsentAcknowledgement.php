<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class LegalConsentAcknowledgement
{
    public function __construct(
        public bool $termsAccepted,
        public string $termsUrl,
        public bool $privacyAccepted,
        public string $privacyUrl,
    ) {
    }
}
