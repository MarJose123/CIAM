<?php

declare(strict_types=1);

namespace App\Identity;

enum AccountState: string
{
    case New = 'new';
    case PendingVerification = 'pending_verification';
    case Invited = 'invited';
    case Active = 'active';
    case Expired = 'expired';
    case Disabled = 'disabled';
}
