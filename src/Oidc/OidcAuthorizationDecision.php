<?php

declare(strict_types=1);

namespace App\Oidc;

final readonly class OidcAuthorizationDecision
{
    public function __construct(
        public string $subjectId,
        public bool $approved,
        public int $expiresAt,
    ) {
    }
}
