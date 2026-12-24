<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use Doctrine\ORM\EntityManagerInterface;

final class OrganizationAccountFixture
{
    public static function assignToDefault(EntityManagerInterface $entityManager, LocalAccount $account): void
    {
        $organization = $entityManager->getRepository(Organization::class)->findOneBy(['default' => true]);

        if (!$organization instanceof Organization) {
            throw new \LogicException('The test database has no default organization.');
        }

        $account->assignOrganization($organization);
    }

    public static function makeOwner(
        EntityManagerInterface $entityManager,
        LocalAccount $account,
        string $organizationName,
    ): Organization {
        return $entityManager->wrapInTransaction(function () use ($entityManager, $account, $organizationName): Organization {
            self::assignToDefault($entityManager, $account);
            $entityManager->persist($account);
            $entityManager->flush();

            $organization = new Organization($organizationName, $account);
            $account->assignOrganization($organization);
            $entityManager->persist($organization);

            return $organization;
        });
    }
}
