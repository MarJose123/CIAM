<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class SocialAuthenticationIntent
{
    public function __construct(public ?int $accountId)
    {
    }
}
