<?php

declare(strict_types=1);

namespace App\Identity;

use InvalidArgumentException;

final class PasswordPolicy
{
    public function validate(string $password): void
    {
        $length = strlen($password);

        if ($length < 12 || $length > 1024) {
            throw new InvalidArgumentException('Password does not meet the length policy.');
        }
    }
}