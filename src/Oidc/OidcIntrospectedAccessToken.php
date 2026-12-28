<?php

declare(strict_types=1);

namespace App\Oidc;

final readonly class OidcIntrospectedAccessToken
{
    /**
     * @param string|list<string> $audience
     * @param list<string>        $scopes
     */
    public function __construct(
        public string $issuer,
        public string|array $audience,
        public string $clientId,
        public ?string $subject,
        public int $issuedAt,
        public int $notBefore,
        public int $expiresAt,
        public string $identifier,
        public array $scopes,
    ) {
    }
}
