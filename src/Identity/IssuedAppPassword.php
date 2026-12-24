<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountAppPassword;

final readonly class IssuedAppPassword
{
    public function __construct(
        public AccountAppPassword $password,
        public string $token,
    ) {
    }
}
