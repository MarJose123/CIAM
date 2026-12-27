<?php

declare(strict_types=1);

namespace App\Oidc;

use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use Psr\Clock\ClockInterface;

final class IssuerAwareAccessTokenEntity implements AccessTokenEntityInterface
{
    use EntityTrait;
    use TokenEntityTrait;

    private ?Configuration $jwtConfiguration = null;

    /**
     * @param non-empty-string                 $issuer
     * @param non-empty-string                 $keyId
     * @param non-empty-list<non-empty-string> $audiences
     * @param array<non-empty-string, mixed>   $extraClaims
     * @param non-empty-string                 $publicKeyContents
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $keyId,
        private readonly array $audiences,
        private readonly array $extraClaims,
        private readonly string $publicKeyContents,
        private readonly ClockInterface $clock,
    ) {
    }

    public function capExpiryAtFiveMinutes(): void
    {
        $maximumExpiry = $this->clock->now()->add(new \DateInterval('PT5M'));
        $expiry = $this->getExpiryDateTime();
        if ($expiry > $maximumExpiry) {
            $this->setExpiryDateTime($maximumExpiry);
        }
    }

    public function setPrivateKey(CryptKeyInterface $privateKey): void
    {
        $contents = $privateKey->getKeyContents();
        if ($contents === '') {
            throw new \RuntimeException('Private signing key is empty.');
        }

        $signingKey = InMemory::plainText($contents, $privateKey->getPassPhrase() ?? '');
        $verificationKey = InMemory::plainText($this->publicKeyContents);
        $this->jwtConfiguration = Configuration::forAsymmetricSigner(new Sha256(), $signingKey, $verificationKey);
    }

    public function toString(): string
    {
        $configuration = $this->jwtConfiguration;
        if ($configuration === null) {
            throw new \LogicException('A private signing key must be configured before token serialization.');
        }

        $now = $this->clock->now();
        $expiry = $this->getExpiryDateTime();
        $maximumExpiry = $now->add(new \DateInterval('PT5M'));
        if ($expiry > $maximumExpiry) {
            $expiry = $maximumExpiry;
        }
        $scopes = array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $this->getScopes());
        $subject = $this->getUserIdentifier() ?? $this->getClient()->getIdentifier();
        $builder = $configuration->builder()
            ->withHeader('typ', 'at+jwt')
            ->withHeader('kid', $this->keyId)
            ->issuedBy($this->issuer)
            ->permittedFor(...$this->audiences)
            ->identifiedBy($this->getIdentifier())
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($expiry)
            ->relatedTo($subject)
            ->withClaim('client_id', $this->getClient()->getIdentifier())
            ->withClaim('scope', implode(' ', $scopes));

        foreach ($this->extraClaims as $name => $value) {
            if (in_array($name, ['iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'sub', 'scope', 'scopes', 'client_id'], true)) {
                throw new \InvalidArgumentException(sprintf('The "%s" claim is reserved by the OAuth token.', $name));
            }
            $builder = $builder->withClaim($name, $value);
        }

        $token = $builder->getToken($configuration->signer(), $configuration->signingKey());

        return $token->toString();
    }
}
