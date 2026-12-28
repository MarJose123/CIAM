<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use App\Entity\ResourceApplication;
use App\Identity\AccountState;
use App\Repository\LocalAccountRepository;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Repository\ResourceApplicationRepository;
use Doctrine\ORM\EntityManagerInterface;
use Lcobucci\JWT\UnencryptedToken;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use Psr\Clock\ClockInterface;

final readonly class OidcAccessTokenStateValidator
{
    /** @var non-empty-string */
    private string $issuer;

    public function __construct(
        private AccessTokenManagerInterface $tokens,
        private EntityManagerInterface $entityManager,
        private RegisteredOidcClientRepository $clients,
        private LocalAccountRepository $accounts,
        private OidcConsentGrantRepository $consentGrants,
        private ResourceApplicationRepository $resourceApplications,
        private CiamScopeRegistry $scopeRegistry,
        private ClockInterface $clock,
        string $identityPublicBaseUrl,
    ) {
        $issuer = rtrim($identityPublicBaseUrl, '/');
        if ($issuer === '') {
            throw new \LogicException('The canonical identity issuer must be configured.');
        }

        $this->issuer = $issuer;
    }

    public function validate(UnencryptedToken $jwt): ?OidcIntrospectedAccessToken
    {
        $claims = $jwt->claims()->all();
        $allowedClaims = ['iss', 'aud', 'iat', 'nbf', 'exp', 'jti', 'client_id', 'scope', 'sub'];
        if (array_diff(array_keys($claims), $allowedClaims) !== []) {
            return null;
        }

        foreach (['iss', 'aud', 'iat', 'nbf', 'exp', 'jti', 'client_id', 'scope'] as $requiredClaim) {
            if (!array_key_exists($requiredClaim, $claims)) {
                return null;
            }
        }

        $issuer = $claims['iss'];
        $identifier = $claims['jti'];
        $clientId = $claims['client_id'];
        $scope = $claims['scope'];
        $issuedAt = $claims['iat'];
        $notBefore = $claims['nbf'];
        $expiresAt = $claims['exp'];
        $subject = $claims['sub'] ?? null;
        $audiences = $claims['aud'];
        if (is_string($audiences)) {
            $audiences = [$audiences];
        }

        if (
            !is_string($issuer)
            || $issuer !== $this->issuer
            || !is_string($identifier)
            || preg_match('/\A[A-Za-z0-9._~-]{1,255}\z/D', $identifier) !== 1
            || !is_string($clientId)
            || $clientId === ''
            || strlen($clientId) > 255
            || !is_string($scope)
            || preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*\z/D', $scope) !== 1
            || (!$issuedAt instanceof \DateTimeImmutable)
            || (!$notBefore instanceof \DateTimeImmutable)
            || (!$expiresAt instanceof \DateTimeImmutable)
            || ($subject !== null && (!is_string($subject) || $subject === '' || strlen($subject) > 255))
            || !is_array($audiences)
            || !array_is_list($audiences)
            || $audiences === []
        ) {
            return null;
        }

        $scopeIdentifiers = explode(' ', $scope);
        if (count(array_unique($scopeIdentifiers, SORT_STRING)) !== count($scopeIdentifiers)) {
            return null;
        }

        foreach ($audiences as $audience) {
            if (!is_string($audience) || $audience === '') {
                return null;
            }
        }
        if (count(array_unique($audiences, SORT_STRING)) !== count($audiences)) {
            return null;
        }

        $expectedAudiences = $this->scopeRegistry->audiencesForScopes($scopeIdentifiers);
        $resourceKeys = $this->scopeRegistry->resourceKeysForScopes($scopeIdentifiers);
        if ($expectedAudiences === null || $expectedAudiences === [] || $resourceKeys === null) {
            return null;
        }

        $actualAudienceSet = $audiences;
        $expectedAudienceSet = $expectedAudiences;
        sort($actualAudienceSet, SORT_STRING);
        sort($expectedAudienceSet, SORT_STRING);
        if ($actualAudienceSet !== $expectedAudienceSet) {
            return null;
        }

        $now = $this->clock->now();
        if (
            $issuedAt > $now
            || $notBefore > $now
            || $expiresAt <= $now
            || $expiresAt <= $issuedAt
            || $expiresAt <= $notBefore
            || $notBefore->getTimestamp() !== $issuedAt->getTimestamp()
            || $expiresAt->getTimestamp() - $issuedAt->getTimestamp() > 300
        ) {
            return null;
        }

        $storedToken = $this->tokens->find($identifier);
        if ($storedToken === null) {
            return null;
        }

        $storedClient = $storedToken->getClient();
        $this->entityManager->refresh($storedClient);
        if (
            $storedToken->getIdentifier() !== $identifier
            || $storedToken->isRevoked()
            || $storedToken->getExpiry()->getTimestamp() !== $expiresAt->getTimestamp()
            || $storedClient->getIdentifier() !== $clientId
            || $storedToken->getExpiry() <= $now
        ) {
            return null;
        }

        $registeredClient = $this->clients->findByClientId($clientId);
        if (!$registeredClient instanceof RegisteredOidcClient) {
            return null;
        }
        $this->entityManager->refresh($registeredClient);
        if (!$registeredClient->isActive()) {
            return null;
        }

        $storedScopes = array_map(strval(...), $storedToken->getScopes());
        $clientScopes = array_map(strval(...), $registeredClient->getScopes());
        $scopeSet = $scopeIdentifiers;
        $storedScopeSet = $storedScopes;
        sort($scopeSet, SORT_STRING);
        sort($storedScopeSet, SORT_STRING);
        if ($scopeSet !== $storedScopeSet) {
            return null;
        }

        $userIdentifier = $storedToken->getUserIdentifier();
        if ($userIdentifier !== null) {
            if ($subject !== $userIdentifier || !in_array('authorization_code', array_map(strval(...), $registeredClient->getGrants()), true)) {
                return null;
            }

            $account = $this->accounts->findBySubjectId($userIdentifier);
            if (!$account instanceof LocalAccount) {
                return null;
            }
            $this->entityManager->refresh($account);
            if (!$account->isActive() || $account->getState() !== AccountState::Active) {
                return null;
            }

            $grant = $this->consentGrants->findForAccountAndClient($account, $registeredClient);
            if ($grant === null) {
                return null;
            }
            $this->entityManager->refresh($grant);
            foreach ($scopeIdentifiers as $scopeIdentifier) {
                if (!in_array($scopeIdentifier, $grant->getScopes(), true)) {
                    return null;
                }
            }

            $grantType = 'authorization_code';
        } else {
            if (($subject !== null && $subject !== $clientId)
                || !in_array('client_credentials', array_map(strval(...), $registeredClient->getGrants()), true)
            ) {
                return null;
            }

            $grantType = 'client_credentials';
        }

        foreach ($scopeIdentifiers as $scopeIdentifier) {
            if (
                !$this->scopeRegistry->allowsGrant($scopeIdentifier, $grantType)
                || !in_array($scopeIdentifier, $clientScopes, true)
            ) {
                return null;
            }
        }

        foreach ($resourceKeys as $resourceKey) {
            $resourceApplication = $this->resourceApplications->find($resourceKey);
            if (!$resourceApplication instanceof ResourceApplication) {
                return null;
            }
            $this->entityManager->refresh($resourceApplication);
            if (!$resourceApplication->isEnabled() || $resourceApplication->getCatalogVersion() !== $this->scopeRegistry->version()) {
                return null;
            }
        }

        $normalizedAudience = count($expectedAudiences) === 1 ? $expectedAudiences[0] : $expectedAudiences;

        return new OidcIntrospectedAccessToken(
            $issuer,
            $normalizedAudience,
            $clientId,
            $subject,
            $issuedAt->getTimestamp(),
            $notBefore->getTimestamp(),
            $expiresAt->getTimestamp(),
            $identifier,
            $scopeIdentifiers,
        );
    }
}
