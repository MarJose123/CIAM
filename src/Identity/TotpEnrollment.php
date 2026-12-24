<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class TotpEnrollment
{
    /** @var non-empty-string */
    public string $secret;

    public function __construct(
        #[\SensitiveParameter] string $secret,
        public string $provisioningUri,
    ) {
        if ($secret === '') {
            throw new \InvalidArgumentException('TOTP secret must not be empty.');
        }

        $this->secret = $secret;
    }
}
