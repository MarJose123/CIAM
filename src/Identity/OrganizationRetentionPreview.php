<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class OrganizationRetentionPreview
{
    public function __construct(
        public int $currentDays,
        public int $requestedDays,
        public int $eventCount,
        public \DateTimeImmutable $cutoff,
    ) {
    }
}
