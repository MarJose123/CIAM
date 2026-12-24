<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class ResolvedIpMetadata
{
    public function __construct(
        public string $countryCode,
        public ?string $countryName,
        public ?string $networkLabel,
    ) {
    }
}
