<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\ResourceApplication;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<ResourceApplication> */
final class ResourceApplicationRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, ResourceApplication::class);
    }
}
