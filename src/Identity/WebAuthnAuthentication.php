<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountWebAuthnCredential;
use App\Entity\LocalAccount;

interface WebAuthnAuthentication
{
    public function isConfigured(): bool;

    public function hasCredentials(LocalAccount $account): bool;

    /** @return list<AccountWebAuthnCredential> */
    public function credentialsFor(LocalAccount $account): array;

    public function removeCredential(LocalAccount $account, int $credentialId): bool;

    /** @return array<string, mixed> */
    public function authenticationOptions(LocalAccount $account): array;

    public function verifyAssertion(LocalAccount $account, string $credentialJson): bool;
}
