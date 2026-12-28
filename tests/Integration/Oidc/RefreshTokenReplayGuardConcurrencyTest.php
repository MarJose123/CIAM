<?php

declare(strict_types=1);

namespace App\Tests\Integration\Oidc;

use App\Oidc\RefreshTokenReplayGuard;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Process\Process;

final class RefreshTokenReplayGuardConcurrencyTest extends KernelTestCase
{
    public function testSecondTransactionObservesRevocationAfterWaitingForRefreshTokenLock(): void
    {
        self::bootKernel();
        $containerConnection = static::getContainer()->get(Connection::class);
        self::assertInstanceOf(Connection::class, $containerConnection);
        self::assertInstanceOf(RefreshTokenReplayGuard::class, static::getContainer()->get(RefreshTokenReplayGuard::class));

        $connectionParams = $containerConnection->getParams();
        $databaseName = $connectionParams['dbname'] ?? null;
        self::assertIsString($databaseName);
        self::assertStringEndsWith('_test', $databaseName, 'The concurrency test must use the isolated _test database.');
        unset($connectionParams['wrapperClass']);

        $databaseUrl = $_SERVER['DATABASE_URL'] ?? $_ENV['DATABASE_URL'] ?? getenv('DATABASE_URL');
        self::assertIsString($databaseUrl);

        $setupConnection = DriverManager::getConnection($connectionParams);
        $lockConnection = DriverManager::getConnection($connectionParams);
        $observerConnection = DriverManager::getConnection($connectionParams);
        $identifier = bin2hex(random_bytes(40));
        $worker = null;

        try {
            $setupConnection->executeStatement(
                "INSERT INTO oauth2_refresh_token (identifier, expiry, revoked, access_token) VALUES (:identifier, CURRENT_TIMESTAMP + INTERVAL '1 hour', FALSE, NULL)",
                ['identifier' => $identifier],
            );

            $lockConnection->beginTransaction();
            (new RefreshTokenReplayGuard($lockConnection))->claimActiveToken($identifier);
            $lockBackendPid = $lockConnection->fetchOne('SELECT pg_backend_pid()');
            self::assertIsNumeric($lockBackendPid);
            $lockBackendPid = (int) $lockBackendPid;

            $projectRoot = dirname(__DIR__, 3);
            $worker = new Process(
                [PHP_BINARY, $projectRoot.'/tests/Support/RefreshTokenReplayGuardLockWorker.php'],
                $projectRoot,
                [
                    'REFRESH_TOKEN_REPLAY_DATABASE_URL' => $databaseUrl,
                    'REFRESH_TOKEN_REPLAY_IDENTIFIER' => $identifier,
                ],
            );
            $worker->setTimeout(20);
            $worker->start();
            $workerBackendPid = $this->workerBackendPid($worker);

            self::assertTrue(
                $this->waitForLock($observerConnection, $worker, $workerBackendPid, $lockBackendPid),
                'The second transaction must be waiting on the presented refresh-token row before revocation commits.',
            );

            $lockConnection->executeStatement(
                'UPDATE oauth2_refresh_token SET revoked = TRUE WHERE identifier = :identifier',
                ['identifier' => $identifier],
            );
            $lockConnection->commit();

            $worker->wait();
            self::assertTrue($worker->isSuccessful(), $worker->getErrorOutput());
            $workerOutput = preg_split('/\R/', trim($worker->getOutput())) ?: [];
            self::assertSame('revoked', $workerOutput[1] ?? null);
        } finally {
            if ($worker instanceof Process && $worker->isRunning()) {
                $worker->stop(1);
            }
            if ($lockConnection->isTransactionActive()) {
                $lockConnection->rollBack();
            }

            $setupConnection->executeStatement(
                'DELETE FROM oauth2_refresh_token WHERE identifier = :identifier',
                ['identifier' => $identifier],
            );
            $setupConnection->close();
            $lockConnection->close();
            $observerConnection->close();
        }
    }

    private function workerBackendPid(Process $worker): int
    {
        $output = '';
        $deadline = microtime(true) + 10;
        while (microtime(true) < $deadline) {
            $output .= $worker->getIncrementalOutput();
            if (preg_match('/^(\d+)/', $output, $matches) === 1) {
                return (int) $matches[1];
            }
            if (!$worker->isRunning()) {
                break;
            }

            usleep(10_000);
        }

        throw new \RuntimeException('The refresh-token lock worker did not report its PostgreSQL backend. '.$worker->getErrorOutput());
    }

    private function waitForLock(Connection $observer, Process $worker, int $workerPid, int $lockPid): bool
    {
        $deadline = microtime(true) + 10;
        do {
            $blocking = $observer->fetchOne(
                'SELECT COUNT(*) FROM pg_stat_activity WHERE pid = :worker AND :locker = ANY(pg_blocking_pids(pid))',
                ['worker' => $workerPid, 'locker' => $lockPid],
            );
            self::assertIsNumeric($blocking);
            if ((int) $blocking === 1) {
                return true;
            }
            if (!$worker->isRunning()) {
                return false;
            }

            usleep(10_000);
        } while (microtime(true) < $deadline);

        return false;
    }
}
