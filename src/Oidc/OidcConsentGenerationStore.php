<?php

declare(strict_types=1);

namespace App\Oidc;

use Doctrine\DBAL\Connection;

final readonly class OidcConsentGenerationStore
{
    public function __construct(private Connection $connection)
    {
    }

    public function currentGeneration(int $accountId, string $clientId): int
    {
        $generation = $this->connection->fetchOne(
            'SELECT generation FROM oidc_consent_generations WHERE account_id = :account_id AND client_id = :client_id',
            ['account_id' => $accountId, 'client_id' => $clientId],
        );

        return $generation === false ? 0 : $this->asGeneration($generation);
    }

    public function increment(int $accountId, string $clientId): int
    {
        $generation = $this->connection->fetchOne(
            <<<'SQL'
                INSERT INTO oidc_consent_generations (account_id, client_id, generation, updated_at)
                VALUES (:account_id, :client_id, 1, clock_timestamp())
                ON CONFLICT (account_id, client_id)
                DO UPDATE SET
                    generation = oidc_consent_generations.generation + 1,
                    updated_at = clock_timestamp()
                RETURNING generation
                SQL,
            ['account_id' => $accountId, 'client_id' => $clientId],
        );

        return $this->asGeneration($generation);
    }

    private function asGeneration(mixed $value): int
    {
        if (!is_int($value) && !is_string($value)) {
            throw new \UnexpectedValueException('The persisted OIDC consent generation is invalid.');
        }

        $generation = filter_var($value, FILTER_VALIDATE_INT);
        if (!is_int($generation) || $generation < 0) {
            throw new \UnexpectedValueException('The persisted OIDC consent generation is invalid.');
        }

        return $generation;
    }
}
