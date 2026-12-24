<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class AccountSessionDigest
{
    /** @var array<string, string> */
    private array $keys;

    public function __construct(
        string $keysJson,
        private string $activeVersion,
    ) {
        $this->keys = $this->decodeKeys($keysJson);
    }

    public function isConfigured(): bool
    {
        return isset($this->keys[$this->activeVersion]);
    }

    /** @return list<string> */
    public function versions(): array
    {
        return array_keys($this->keys);
    }

    /** @return array{key_version: string, session_digest: string} */
    public function activeDigest(string $sessionId): array
    {
        $digests = $this->digestsForSession($sessionId);

        return [
            'key_version' => $this->activeVersion,
            'session_digest' => $digests[$this->activeVersion],
        ];
    }

    /** @return array<string, string> */
    public function digestsForSession(string $sessionId): array
    {
        if (!$this->isConfigured() || $sessionId === '' || strlen($sessionId) > 256) {
            throw new AccountSessionTrackingUnavailable();
        }

        $digests = [];
        foreach ($this->keys as $version => $key) {
            $digests[$version] = hash_hmac('sha256', "account-session-id\0".$version."\0".$sessionId, $key);
        }

        return $digests;
    }

    /** @return array<string, string> */
    private function decodeKeys(string $keysJson): array
    {
        if ($keysJson === '' || strlen($keysJson) > 4096) {
            return [];
        }

        try {
            $decoded = json_decode($keysJson, true, flags: JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || array_is_list($decoded) || count($decoded) > 10) {
            return [];
        }

        $keys = [];
        foreach ($decoded as $version => $encodedKey) {
            if (
                !is_string($version)
                || preg_match('/\Av[1-9][0-9]{0,5}\z/D', $version) !== 1
                || !is_string($encodedKey)
                || ($key = base64_decode($encodedKey, true)) === false
                || strlen($key) < 32
            ) {
                return [];
            }

            $keys[$version] = $key;
        }

        return $keys;
    }
}
