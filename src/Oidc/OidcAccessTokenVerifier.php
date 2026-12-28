<?php

declare(strict_types=1);

namespace App\Oidc;

use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use League\OAuth2\Server\CryptKey;
use Psr\Clock\ClockInterface;

final readonly class OidcAccessTokenVerifier
{
    /** @var array<string, InMemory> */
    private array $verificationKeys;

    private Configuration $parser;

    /** @var non-empty-string */
    private string $issuer;

    public function __construct(
        private ClockInterface $clock,
        string $publicKey,
        string $previousPublicKeysJson,
        string $identityPublicBaseUrl,
    ) {
        $issuer = rtrim($identityPublicBaseUrl, '/');
        if ($issuer === '') {
            throw new \LogicException('The canonical identity issuer must be configured.');
        }
        $this->issuer = $issuer;

        $currentKeyContents = (new CryptKey($publicKey, null, false))->getKeyContents();
        if ($currentKeyContents === '') {
            throw new \LogicException('The configured active public key is empty.');
        }

        $previousKeys = json_decode($previousPublicKeysJson, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($previousKeys) || !array_is_list($previousKeys)) {
            throw new \UnexpectedValueException('Previous signing keys must be a JSON list of public PEM keys.');
        }

        $verificationKeys = [];
        foreach ([$currentKeyContents, ...$previousKeys] as $keyContents) {
            if (!is_string($keyContents) || $keyContents === '') {
                throw new \UnexpectedValueException('Configured public signing keys must be non-empty PEM values.');
            }

            $keyId = sha1($keyContents);
            $verificationKeys[$keyId] = InMemory::plainText($keyContents);
        }
        $this->verificationKeys = $verificationKeys;
        $parserKey = InMemory::plainText($currentKeyContents);
        $this->parser = Configuration::forAsymmetricSigner(new Sha256(), $parserKey, $parserKey);
    }

    public function verify(string $jwt): ?UnencryptedToken
    {
        if (
            strlen($jwt) > 8192
            || preg_match('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/D', $jwt) !== 1
        ) {
            return null;
        }

        try {
            $token = $this->parser->parser()->parse($jwt);
            if (!$token instanceof UnencryptedToken || $token->headers()->get('typ') !== 'at+jwt') {
                return null;
            }

            $keyId = $token->headers()->get('kid');
            if (!is_string($keyId) || $keyId === '' || !isset($this->verificationKeys[$keyId])) {
                return null;
            }

            return $this->parser->validator()->validate(
                $token,
                new SignedWith(new Sha256(), $this->verificationKeys[$keyId]),
                new IssuedBy($this->issuer),
                new StrictValidAt($this->clock),
            ) ? $token : null;
        } catch (\Lcobucci\JWT\Exception|\InvalidArgumentException) {
            return null;
        }
    }
}
