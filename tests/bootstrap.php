<?php

declare(strict_types=1);

use Defuse\Crypto\Key;
use Symfony\Component\Dotenv\Dotenv;

require dirname(__DIR__).'/vendor/autoload.php';

new Dotenv()->bootEnv(dirname(__DIR__).'/.env.test');

$databaseUrl = $_SERVER['DATABASE_URL'] ?? $_ENV['DATABASE_URL'] ?? getenv('DATABASE_URL');
$databaseUrlParts = is_string($databaseUrl) ? parse_url($databaseUrl) : false;
if (!is_array($databaseUrlParts) || !in_array(strtolower($databaseUrlParts['scheme'] ?? ''), ['postgres', 'postgresql'], true)) {
    throw new RuntimeException('Tests require a PostgreSQL DATABASE_URL.');
}

$databaseName = rawurldecode(ltrim($databaseUrlParts['path'] ?? '', '/'));
if (!str_ends_with($databaseName, '_test')) {
    throw new RuntimeException('The test database name must end with "_test" to protect non-test data.');
}

if (getenv('IDP_MFA_ENCRYPTION_KEY') === false && !isset($_SERVER['IDP_MFA_ENCRYPTION_KEY'])) {
    $testKey = Key::createNewRandomKey()->saveToAsciiSafeString();
    $_SERVER['IDP_MFA_ENCRYPTION_KEY'] = $testKey;
    $_ENV['IDP_MFA_ENCRYPTION_KEY'] = $testKey;
    putenv('IDP_MFA_ENCRYPTION_KEY='.$testKey);
}

if ($_SERVER['APP_DEBUG']) {
    umask(0000);
}
