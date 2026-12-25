<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountSession;

final readonly class AccountSessionView
{
    public function __construct(
        public AccountSession $session,
        public bool $current,
    ) {
    }
}
