<?php

declare(strict_types=1);

namespace App\Identity;

interface IdentityAuthenticatorInterface
{
    public function authenticate(string $email, #[\SensitiveParameter] string $password): ?CredentialAuthentication;
}
