<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\ResourceServerCredential;

interface ResourceServerCredentialLookupInterface
{
    public function findByIdentifier(string $identifier): ?ResourceServerCredential;
}
