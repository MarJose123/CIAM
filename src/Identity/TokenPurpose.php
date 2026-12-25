<?php

declare(strict_types=1);

namespace App\Identity;

enum TokenPurpose: string
{
    case EmailVerification = 'email_verification';
    case EmailChangeVerification = 'email_change_verification';
    case Invitation = 'invitation';
    case PasswordRecovery = 'password_recovery';
}
