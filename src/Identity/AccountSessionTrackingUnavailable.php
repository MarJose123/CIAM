<?php

declare(strict_types=1);

namespace App\Identity;

final class AccountSessionTrackingUnavailable extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('Account session tracking is not configured.');
    }
}
