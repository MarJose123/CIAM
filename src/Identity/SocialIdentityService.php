<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\SocialIdentity;
use App\Repository\SocialIdentityRepository;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;

final readonly class SocialIdentityService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private SocialIdentityRepository $identities,
        private IdentityAuditLogger $audit,
    ) {
    }

    public function findAccount(SocialProvider $provider, string $subject): ?LocalAccount
    {
        return $this->identities->findByProviderAndSubject($provider, $subject)?->getAccount();
    }

    public function link(LocalAccount $account, SocialProvider $provider, string $subject): bool
    {
        if (!$account->isActive() || $account->getId() === null) {
            return false;
        }

        try {
            return $this->entityManager->wrapInTransaction(function () use ($account, $provider, $subject): bool {
                $existing = $this->identities->findByProviderAndSubject($provider, $subject);

                if ($existing !== null) {
                    if ($existing->getAccount()->getId() === $account->getId()) {
                        return true;
                    }

                    $this->audit->record('account.social_link_rejected', $account);

                    return false;
                }

                $this->entityManager->persist(new SocialIdentity($provider, $subject, $account));
                $this->audit->record('account.social_identity_linked', $account);

                return true;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (str_contains($exception->getMessage(), 'uniq_social_identity_provider_subject')
                || str_contains($exception->getMessage(), 'social_identities.provider')
            ) {
                return false;
            }

            throw $exception;
        }
    }
}
