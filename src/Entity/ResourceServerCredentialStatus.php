<?php

declare(strict_types=1);

namespace App\Entity;

enum ResourceServerCredentialStatus: string
{
    case Active = 'active';
    case Revoked = 'revoked';
}
