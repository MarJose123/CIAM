<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final readonly class AccountPasswordService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private UserPasswordHasherInterface $passwordHasher,
        private PasswordPolicy $passwordPolicy,
        private IdentityAuditLogger $audit,
    ) {
    }

    public function change(LocalAccount $account, string $currentPassword, string $newPassword): bool
    {
        if (
            !$account->isActive()
            || $account->getPassword() === null
            || !$this->passwordHasher->isPasswordValid($account, $currentPassword)
        ) {
            return false;
        }

        return $this->setNewPassword($account, $newPassword);
    }

    public function enroll(LocalAccount $account, string $newPassword): bool
    {
        if (!$account->isActive() || $account->getPassword() !== null) {
            return false;
        }

        return $this->setNewPassword($account, $newPassword);
    }

    private function setNewPassword(LocalAccount $account, string $newPassword): bool
    {
        try {
            $this->passwordPolicy->validate($newPassword);
        } catch (\InvalidArgumentException) {
            return false;
        }

        if ($this->passwordHasher->isPasswordValid($account, $newPassword)) {
            return false;
        }

        $account->setPasswordHash($this->passwordHasher->hashPassword($account, $newPassword));
        $account->incrementSecurityVersion();
        $this->entityManager->flush();
        $this->audit->record('account.password_changed', $account);

        return true;
    }
}
