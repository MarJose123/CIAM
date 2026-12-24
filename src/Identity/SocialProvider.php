<?php

declare(strict_types=1);

namespace App\Identity;

enum SocialProvider: string
{
    case Google = 'google';
    case Facebook = 'facebook';
    case Github = 'github';
    case Microsoft = 'microsoft';

    public function label(): string
    {
        return match ($this) {
            self::Google => 'Google',
            self::Facebook => 'Facebook',
            self::Github => 'GitHub',
            self::Microsoft => 'Microsoft',
        };
    }
}
