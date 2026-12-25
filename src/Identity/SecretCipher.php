<?php

declare(strict_types=1);

namespace App\Identity;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;

final readonly class SecretCipher
{
    private Key $key;

    public function __construct(#[\SensitiveParameter] string $encodedKey)
    {
        $this->key = Key::loadFromAsciiSafeString($encodedKey);
    }

    public function encrypt(#[\SensitiveParameter] string $plaintext): string
    {
        return Crypto::encrypt($plaintext, $this->key);
    }

    public function decrypt(#[\SensitiveParameter] string $ciphertext): string
    {
        return Crypto::decrypt($ciphertext, $this->key);
    }
}
