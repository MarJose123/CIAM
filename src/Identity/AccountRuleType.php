<?php

declare(strict_types=1);

namespace App\Identity;

enum AccountRuleType: string
{
    case Ip = 'ip';
    case Country = 'country';
}
