<?php

declare(strict_types=1);

namespace App\Oidc;

final readonly class OidcAuthorizationDecision
{
    /** @param list<string> $scopes */
    public function __construct(
        public string $subjectId,
        public bool $approved,
        public int $expiresAt,
        public string $clientConfigurationFingerprint,
        public string $clientId,
        public array $scopes,
        public string $redirectUri,
        public int $consentGeneration,
    ) {
    }
}
