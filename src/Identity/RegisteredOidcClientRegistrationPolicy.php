<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\RegisteredOidcClientType;
use App\Oidc\CiamScopeRegistry;

final readonly class RegisteredOidcClientRegistrationPolicy
{
    public function __construct(
        private CiamScopeRegistry $scopeRegistry,
        private OidcRedirectUriValidator $redirectUris,
    ) {
    }

    /**
     * @return array{
     *     client_type: RegisteredOidcClientType,
     *     grant_type: 'authorization_code'|'client_credentials',
     *     grants: list<'authorization_code'|'client_credentials'|'refresh_token'>,
     *     scopes: list<non-empty-string>,
     *     redirect_uris: list<non-empty-string>
     * }
     */
    public function validate(RegisteredOidcClientFormData $data): array
    {
        $clientType = RegisteredOidcClientType::tryFrom($data->clientType);
        if ($clientType === null) {
            throw new \InvalidArgumentException('Client configuration is invalid.');
        }

        $grantType = match ($data->grantType) {
            'authorization_code' => 'authorization_code',
            'client_credentials' => 'client_credentials',
            default => throw new \InvalidArgumentException('Client configuration is invalid.'),
        };

        if ($clientType === RegisteredOidcClientType::Public && $grantType !== 'authorization_code') {
            throw new \InvalidArgumentException('Public clients can use only Authorization Code.');
        }

        if ($data->allowRefreshTokens && $grantType !== 'authorization_code') {
            throw new \InvalidArgumentException('Refresh tokens require Authorization Code.');
        }

        if (trim($data->name) === '' || strlen($data->name) > 128 || $data->scopes === []) {
            throw new \InvalidArgumentException('Client name and at least one API permission are required.');
        }

        if (count(array_unique($data->scopes)) !== count($data->scopes)) {
            throw new \InvalidArgumentException('API permissions must not be duplicated.');
        }

        $availableScopes = $this->scopeRegistry->openApiApiScopes();
        $scopes = [];
        foreach ($data->scopes as $scope) {
            if ($scope === '' || !isset($availableScopes[$scope]) || !$this->scopeRegistry->allowsGrant($scope, $grantType)) {
                throw new \InvalidArgumentException('Choose only enabled API permissions for the selected grant.');
            }
            $scopes[] = $scope;
        }

        if ($data->allowRefreshTokens) {
            if (!$this->scopeRegistry->isEnabled('offline_access') || !$this->scopeRegistry->allowsGrant('offline_access', 'authorization_code')) {
                throw new \InvalidArgumentException('Refresh tokens require the enabled offline_access identity scope.');
            }
            $scopes[] = 'offline_access';
        }

        $redirectUris = $this->redirectUris->fromLines($data->redirectUris);
        if (($grantType === 'authorization_code' && $redirectUris === [])
            || ($grantType === 'client_credentials' && $redirectUris !== [])
        ) {
            throw new \InvalidArgumentException('Authorization Code clients require callbacks; Client Credentials clients cannot have callbacks.');
        }

        return [
            'client_type' => $clientType,
            'grant_type' => $grantType,
            'grants' => $data->allowRefreshTokens ? ['authorization_code', 'refresh_token'] : [$grantType],
            'scopes' => $scopes,
            'redirect_uris' => $redirectUris,
        ];
    }
}
