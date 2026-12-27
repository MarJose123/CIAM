<?php

declare(strict_types=1);

namespace App\Oidc;

final readonly class PendingOidcAuthorization
{
    /**
     * @param list<string>          $scopes
     * @param array<string, string> $parameters
     */
    public function __construct(
        public string $ticket,
        public string $fingerprint,
        public string $clientConfigurationFingerprint,
        public string $subjectId,
        public string $clientName,
        public array $scopes,
        public array $parameters,
        public int $createdAt,
        public int $consentGeneration,
        public ?string $clientId = null,
    ) {
    }
}
