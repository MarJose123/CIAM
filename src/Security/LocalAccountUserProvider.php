<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\LocalAccount;
use App\Repository\LocalAccountRepository;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/** @implements UserProviderInterface<LocalAccount> */
final readonly class LocalAccountUserProvider implements UserProviderInterface
{
    public function __construct(private LocalAccountRepository $accounts)
    {
    }

    public function loadUserByIdentifier(string $identifier): LocalAccount
    {
        $account = $this->accounts->findBySubjectId($identifier)
            ?? $this->accounts->findByEmail(strtolower(trim($identifier)));

        if ($account === null) {
            $exception = new UserNotFoundException('The local account was not found.');
            $exception->setUserIdentifier($identifier);

            throw $exception;
        }

        return $account;
    }

    public function refreshUser(UserInterface $user): LocalAccount
    {
        if (!$user instanceof LocalAccount) {
            throw new UnsupportedUserException(sprintf('Instances of "%s" are not supported.', $user::class));
        }

        $id = $user->getId();
        $account = $id === null ? null : $this->accounts->find($id);

        if (!$account instanceof LocalAccount) {
            $exception = new UserNotFoundException('The local account was not found.');
            $exception->setUserIdentifier($user->getUserIdentifier());

            throw $exception;
        }

        return $account;
    }

    public function supportsClass(string $class): bool
    {
        return $class === LocalAccount::class || is_subclass_of($class, LocalAccount::class);
    }
}
