<?php

declare(strict_types=1);

namespace App\Identity;

use Doctrine\ORM\EntityManagerInterface;

final readonly class OidcClientTokenRevoker
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    public function revokeForClient(string $clientId): int
    {
        $connection = $this->entityManager->getConnection();
        $revoked = $connection->executeStatement(
            'UPDATE oauth2_refresh_token AS refresh_token SET revoked = TRUE FROM oauth2_access_token AS access_token WHERE refresh_token.access_token = access_token.identifier AND access_token.client = :client AND refresh_token.revoked = FALSE',
            ['client' => $clientId],
        );
        $revoked += $connection->executeStatement(
            'UPDATE oauth2_authorization_code SET revoked = TRUE WHERE client = :client AND revoked = FALSE',
            ['client' => $clientId],
        );
        $revoked += $connection->executeStatement(
            'UPDATE oauth2_access_token SET revoked = TRUE WHERE client = :client AND revoked = FALSE',
            ['client' => $clientId],
        );

        return (int) $revoked;
    }
}
