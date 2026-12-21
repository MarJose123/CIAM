<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\IdentityToken;
use App\Entity\LocalAccount;
use App\Repository\IdentityTokenRepository;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;

final readonly class IdentityTokenManager
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private IdentityTokenRepository $tokens,
        private ClockInterface $clock,
    ) {
    }

    public function issue(
        LocalAccount $account,
        TokenPurpose $purpose,
        DateTimeImmutable $expiresAt,
        ?DateTimeImmutable $issuedAt = null,
    ): string
    {
        $token = bin2hex(random_bytes(32));
        $this->entityManager->persist(new IdentityToken(
            $account,
            hash('sha256', $token),
            $purpose,
            $expiresAt,
            (int) ($issuedAt ?? $this->clock->now())->format('Uu'),
        ));

        return $token;
    }

    public function hasTokenIssuedAtOrAfter(
        LocalAccount $account,
        TokenPurpose $purpose,
        DateTimeImmutable $requestedAt,
    ): bool {
        return $this->tokens->hasTokenIssuedAtOrAfter($account, $purpose, $requestedAt);
    }

    public function revokeOutstandingForAccount(
        LocalAccount $account,
        TokenPurpose $purpose,
        DateTimeImmutable $revokedAt,
    ): void {
        $this->tokens->revokeOutstandingForAccount($account, $purpose, $revokedAt);
    }

    public function consume(string $token, TokenPurpose $purpose, DateTimeImmutable $consumedAt): ?IdentityToken
    {
        $record = $this->findForConsumption($token, $purpose);

        return $record === null ? null : $this->consumeRecord($record, $consumedAt);
    }

    public function findForConsumption(string $token, TokenPurpose $purpose): ?IdentityToken
    {
        if (preg_match('/\A[a-f0-9]{64}\z/D', $token) !== 1) {
            return null;
        }

        return $this->tokens->findByHashAndPurpose(hash('sha256', $token), $purpose);
    }

    public function consumeRecord(IdentityToken $record, DateTimeImmutable $consumedAt): ?IdentityToken
    {
        return $this->tokens->consume($record, $consumedAt) ? $record : null;
    }
}