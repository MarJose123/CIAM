<?php

declare(strict_types=1);

namespace App\Identity;

enum AccountRuleEffect: string
{
    case Allow = 'allow';
    case Deny = 'deny';
}
