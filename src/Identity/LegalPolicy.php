<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class LegalPolicy
{
    public string $identifier;
    public string $version;

    public function __construct(
        public string $url,
    ) {
        $this->identifier = hash('sha256', $url);
        $this->version = 'url-derived';
    }
}
