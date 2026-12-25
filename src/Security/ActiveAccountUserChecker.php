<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Core\User\UserCheckerInterface;
use Symfony\Component\Security\Core\User\UserInterface;

final class ActiveAccountUserChecker implements UserCheckerInterface
{
    public function checkPreAuth(UserInterface $user): void
    {
        $this->assertActive($user);
    }

    public function checkPostAuth(UserInterface $user, ?TokenInterface $token = null): void
    {
        $this->assertActive($user);
    }

    private function assertActive(UserInterface $user): void
    {
        if ($user instanceof LocalAccount && !$user->isActive()) {
            throw new DisabledException('The account is unavailable.');
        }
    }
}
