<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class LegalPolicy
{
    public function __construct(
        public string $identifier,
        public string $version,
        public string $content,
        public string $url,
    ) {
    }
}