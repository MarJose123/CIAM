<?php

declare(strict_types=1);

namespace App\Security;

final class SafeRedirectPath
{
    public static function resolve(?string $targetPath, string $fallback): string
    {
        if ($targetPath === null || $targetPath === '' || preg_match('/[\x00-\x20\x7f\\\\]/', $targetPath) === 1) {
            return $fallback;
        }

        $parts = parse_url($targetPath);

        if ($parts === false) {
            return $fallback;
        }

        if (isset($parts['scheme']) || isset($parts['host'])) {
            if (!isset($parts['scheme'], $parts['host']) || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
                return $fallback;
            }
        }

        $path = $parts['path'] ?? '';

        if ($path === '' || !str_starts_with($path, '/') || str_starts_with($path, '//')) {
            return $fallback;
        }

        return $path.(isset($parts['query']) ? '?'.$parts['query'] : '');
    }
}
