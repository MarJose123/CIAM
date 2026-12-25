<?php

declare(strict_types=1);

namespace App\Security\Exception;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class MfaRequiredException extends AuthenticationException
{
    public function getMessageKey(): string
    {
        return 'Complete the second authentication factor.';
    }
}
