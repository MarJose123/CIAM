<?php

declare(strict_types=1);

namespace App\Entity;

enum RegisteredOidcClientType: string
{
    case Public = 'public';
    case Confidential = 'confidential';

    public function isConfidential(): bool
    {
        return $this === self::Confidential;
    }
}
