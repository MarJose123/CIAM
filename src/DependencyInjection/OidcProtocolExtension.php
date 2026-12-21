<?php

declare(strict_types=1);

namespace App\DependencyInjection;

use League\Bundle\OAuth2ServerBundle\DependencyInjection\Configuration as LeagueConfiguration;
use LogicException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;

final class OidcProtocolExtension extends Extension implements PrependExtensionInterface
{
    public function load(array $configs, ContainerBuilder $container): void
    {
    }

    public function prepend(ContainerBuilder $container): void
    {
        $configuration = (new Processor())->processConfiguration(
            new LeagueConfiguration(),
            $container->getExtensionConfig('league_oauth2_server'),
        );
        $configuredScopes = $configuration['scopes']['available'] ?? null;
        if (!is_array($configuredScopes) || !array_is_list($configuredScopes)) {
            throw new LogicException('The configured OIDC scopes must be a list.');
        }

        $availableScopes = [];
        foreach ($configuredScopes as $scope) {
            if (!is_string($scope) || $scope === '') {
                throw new LogicException('Every configured OIDC scope must be a non-empty string.');
            }
            $availableScopes[] = $scope;
        }

        /** @var array<string, string> $scopeDescriptions */
        $scopeDescriptions = [
            'openid' => 'Authenticate the end user and obtain a stable subject.',
            'profile' => 'Permit the optional display-name claim in UserInfo.',
            'email' => 'Permit the email claim in UserInfo.',
            'api:read' => 'Read access to relying APIs.',
            'api:write' => 'Write access to relying APIs.',
            'offline_access' => 'Request a refresh token after explicit user consent.',
        ];
        $openApiScopes = [];
        $openApiApiScopes = [];
        foreach ($availableScopes as $scope) {
            $description = $scopeDescriptions[$scope] ?? 'Configured permission supported by this identity provider.';
            $openApiScopes[$scope] = $description;
            if (str_starts_with($scope, 'api:')) {
                $openApiApiScopes[$scope] = $description;
            }
        }

        $container->setParameter('app.oidc.available_scopes', $availableScopes);
        $container->setParameter('app.oidc.openapi_scopes', $openApiScopes);
        $container->setParameter('app.oidc.openapi_api_scopes', $openApiApiScopes);
    }

    public function getAlias(): string
    {
        return 'app_oidc_protocol';
    }
}