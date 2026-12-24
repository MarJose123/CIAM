<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;

final readonly class CredentialAuthentication
{
    public function __construct(
        public LocalAccount $account,
        public bool $requiresMfa,
    ) {
    }
}
