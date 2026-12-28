<?php

declare(strict_types=1);

use Defuse\Crypto\Key;

$projectDirectory = dirname(__DIR__, 2);
$demoDirectory = dirname($projectDirectory).'/ciam-demo';
$environmentPath = $demoDirectory.'/.env.performance.compose';
$ignoreFile = $demoDirectory.'/.gitignore';

if (is_link($demoDirectory) || realpath($demoDirectory) !== $demoDirectory
    || !is_dir($demoDirectory)
    || is_link($ignoreFile) || realpath($ignoreFile) !== $ignoreFile
    || !is_file($ignoreFile)
    || is_link($environmentPath) || file_exists($environmentPath)
    || file_exists($demoDirectory.'/.env') || file_exists($demoDirectory.'/.env.performance')
) {
    fwrite(STDERR, "The sibling demo directory is unsafe or already has sandbox environment files.\n");
    exit(1);
}

$ignoreRules = file_get_contents($ignoreFile);
if (!is_string($ignoreRules) || !in_array('.env.performance.compose', array_map(trim(...), preg_split('/\R/', $ignoreRules) ?: []), true)) {
    fwrite(STDERR, "The Compose environment file is not ignored by the demo project.\n");
    exit(1);
}

require $projectDirectory.'/vendor/autoload.php';

$values = [
    'CIAM_PERFORMANCE_PROJECT_NAME' => 'ciam-performance-'.bin2hex(random_bytes(6)),
    'CIAM_PERFORMANCE_POSTGRES_PASSWORD' => bin2hex(random_bytes(32)),
    'CIAM_PERFORMANCE_REDIS_PASSWORD' => bin2hex(random_bytes(32)),
    'CIAM_PERFORMANCE_APP_SECRET' => bin2hex(random_bytes(32)),
    'CIAM_PERFORMANCE_ACCOUNT_SESSION_HMAC_KEYS' => "'{\"v1\":\"".base64_encode(random_bytes(32))."\"}'",
    'CIAM_PERFORMANCE_ACCOUNT_SESSION_HMAC_ACTIVE_VERSION' => 'v1',
    'CIAM_PERFORMANCE_IDP_MFA_ENCRYPTION_KEY' => Key::createNewRandomKey()->saveToAsciiSafeString(),
    'CIAM_PERFORMANCE_OAUTH_ENCRYPTION_KEY' => bin2hex(random_bytes(16)),
    'CIAM_PERFORMANCE_OAUTH_PASSPHRASE' => bin2hex(random_bytes(32)),
];
$contents = implode("\n", array_map(
    static fn (string $name, string $value): string => $name.'='.$value,
    array_keys($values),
    array_values($values),
))."\n";

$previousUmask = umask(0077);
$file = @fopen($environmentPath, 'x+b');
if (!is_resource($file)) {
    umask($previousUmask);
    fwrite(STDERR, "Could not create the isolated Compose environment file without overwriting existing data.\n");
    exit(1);
}

try {
    if (!chmod($environmentPath, 0600)) {
        throw new RuntimeException('Could not secure the generated environment file.');
    }

    $remaining = $contents;
    while ($remaining !== '') {
        $written = fwrite($file, $remaining);
        if (!is_int($written) || $written < 1) {
            throw new RuntimeException('Could not write the generated environment file.');
        }
        $remaining = substr($remaining, $written);
    }

    if (!fflush($file)) {
        throw new RuntimeException('Could not flush the generated environment file.');
    }
} catch (Throwable $exception) {
    fclose($file);
    @unlink($environmentPath);
    umask($previousUmask);
    fwrite(STDERR, $exception->getMessage()."\n");
    exit(1);
}

fclose($file);
umask($previousUmask);
fwrite(STDOUT, "Created the ignored local performance Compose environment with mode 0600.\n");
