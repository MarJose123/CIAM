<?php

declare(strict_types=1);

use App\Oidc\RefreshTokenReplayGuard;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Tools\DsnParser;
use League\OAuth2\Server\Exception\OAuthServerException;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$databaseUrl = getenv('REFRESH_TOKEN_REPLAY_DATABASE_URL');
$identifier = getenv('REFRESH_TOKEN_REPLAY_IDENTIFIER');
if (!is_string($databaseUrl) || !is_string($identifier)) {
    fwrite(STDERR, 'Refresh-token lock worker configuration is missing.');
    exit(1);
}

$connection = null;
$exitCode = 0;
try {
    $connectionParams = (new DsnParser(['postgresql' => 'pdo_pgsql']))->parse($databaseUrl);
    $connection = DriverManager::getConnection($connectionParams);
    $connection->beginTransaction();
    $backendPid = $connection->fetchOne('SELECT pg_backend_pid()');
    if (!is_numeric($backendPid)) {
        throw new RuntimeException('Invalid PostgreSQL backend PID.');
    }

    fwrite(STDOUT, (string) $backendPid."\n");
    fflush(STDOUT);

    try {
        (new RefreshTokenReplayGuard($connection))->claimActiveToken($identifier);
        $result = 'claimed';
    } catch (OAuthServerException) {
        $result = 'revoked';
    }

    $connection->commit();
    fwrite(STDOUT, $result."\n");
} catch (Throwable) {
    if ($connection instanceof Connection && $connection->isTransactionActive()) {
        $connection->rollBack();
    }
    fwrite(STDERR, 'Refresh-token lock worker failed.');
    $exitCode = 1;
} finally {
    $connection?->close();
}

exit($exitCode);
