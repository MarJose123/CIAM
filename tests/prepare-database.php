<?php

declare(strict_types=1);

use App\Kernel;
use App\Tests\Support\PostgreSqlDatabaseCleaner;

require __DIR__.'/bootstrap.php';

$kernel = new Kernel('test', true);
$kernel->boot();

try {
    PostgreSqlDatabaseCleaner::migrate($kernel);
} finally {
    $kernel->shutdown();
}
