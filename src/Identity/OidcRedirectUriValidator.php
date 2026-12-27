<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class OidcRedirectUriValidator
{
    /**
     * @param mixed $redirectUris raw YAML parameter value validated before use
     *
     * @return list<non-empty-string>
     */
    public function fromList(mixed $redirectUris, bool $production): array
    {
        if (!is_array($redirectUris) || !array_is_list($redirectUris) || $redirectUris === []) {
            throw new \InvalidArgumentException('Callback configuration must be a non-empty list.');
        }

        try {
            $encodedRedirectUris = json_encode($redirectUris, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \InvalidArgumentException('Callback configuration must contain valid URI strings.');
        }

        if (strlen($encodedRedirectUris) > 16384) {
            throw new \InvalidArgumentException('Callback configuration is too long.');
        }

        $validated = [];
        foreach ($redirectUris as $redirectUri) {
            if (!is_string($redirectUri)) {
                throw new \InvalidArgumentException('Every callback must be a URI string.');
            }

            $validated[] = $this->assertValidUri($redirectUri, $production);
        }

        if (count(array_unique($validated)) !== count($validated)) {
            throw new \InvalidArgumentException('Callback URIs must be unique.');
        }

        return $validated;
    }

    /** @return list<non-empty-string> */
    public function fromLines(string $text, bool $production = false): array
    {
        if (strlen($text) > 16384) {
            throw new \InvalidArgumentException('Callback configuration is too long.');
        }

        $lines = preg_split('/\r\n|\n|\r/', $text);
        if (!is_array($lines)) {
            throw new \InvalidArgumentException('Callback configuration is invalid.');
        }

        $redirectUris = [];
        foreach ($lines as $line) {
            $redirectUri = trim($line);
            if ($redirectUri === '') {
                continue;
            }

            $redirectUris[] = $this->assertValidUri($redirectUri, $production);
        }

        if (count(array_unique($redirectUris)) !== count($redirectUris)) {
            throw new \InvalidArgumentException('Callback URIs must be unique.');
        }

        return $redirectUris;
    }

    /** @return non-empty-string */
    private function assertValidUri(string $uri, bool $production): string
    {
        $parts = parse_url($uri);
        if ($uri === ''
            || strlen($uri) > 2048
            || preg_match('/[\x00-\x20\\\\*]/', $uri) === 1
            || filter_var($uri, FILTER_VALIDATE_URL) === false
            || !is_array($parts)
            || !isset($parts['scheme'], $parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])
        ) {
            throw new \InvalidArgumentException('A callback must be an exact absolute URI without wildcards, credentials, or fragments.');
        }

        $scheme = strtolower($parts['scheme']);
        $host = strtolower(trim($parts['host'], '[]'));
        $isLoopback = $host === 'localhost'
            || $host === '::1'
            || (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && str_starts_with($host, '127.'));
        if (($production && $scheme !== 'https')
            || (!$production && $scheme !== 'https' && !($scheme === 'http' && $isLoopback))
        ) {
            throw new \InvalidArgumentException('Callbacks must use HTTPS except for local loopback development.');
        }

        return $uri;
    }
}
