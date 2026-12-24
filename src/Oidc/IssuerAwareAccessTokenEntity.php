<?php

declare(strict_types=1);

namespace App\Oidc;

use Lcobucci\JWT\Builder;
use Lcobucci\JWT\ClaimsFormatter;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

final class IssuerAwareAccessTokenEntity implements AccessTokenEntityInterface
{
    use AccessTokenTrait {
        initJwtConfiguration as private initializeJwtConfiguration;
    }
    use EntityTrait;
    use TokenEntityTrait;

    /**
     * @param non-empty-string               $issuer
     * @param non-empty-string               $keyId
     * @param non-empty-string               $apiAudience
     * @param array<non-empty-string, mixed> $extraClaims
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $keyId,
        private readonly string $apiAudience,
        private readonly array $extraClaims,
    ) {
    }

    public function initJwtConfiguration(): void
    {
        $this->initializeJwtConfiguration();
        $builder = $this->jwtConfiguration->builder()
            ->issuedBy($this->issuer)
            ->permittedFor($this->apiAudience)
            ->withHeader('kid', $this->keyId);

        foreach ($this->extraClaims as $name => $value) {
            if (in_array($name, ['iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'sub', 'scopes'], true)) {
                throw new \InvalidArgumentException(sprintf('The "%s" claim is reserved by the OAuth token.', $name));
            }
            $builder = $builder->withClaim($name, $value);
        }

        $this->jwtConfiguration = $this->jwtConfiguration->withBuilderFactory(
            static fn (ClaimsFormatter $formatter): Builder => $builder,
        );
    }
}
