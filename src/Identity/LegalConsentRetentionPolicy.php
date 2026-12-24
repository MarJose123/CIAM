<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class LegalConsentRetentionPolicy
{
    private ?int $days;

    public function __construct(string $configuredDays)
    {
        $days = filter_var(trim($configuredDays), FILTER_VALIDATE_INT);
        $this->days = is_int($days) && $days >= 365 && $days <= 36500 ? $days : null;
    }

    public function isConfigured(): bool
    {
        return $this->days !== null;
    }

    public function days(): int
    {
        return $this->days ?? throw new \LogicException('Legal-consent retention is not explicitly configured.');
    }
}
