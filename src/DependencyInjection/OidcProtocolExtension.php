<?php

declare(strict_types=1);

namespace App\DependencyInjection;

use App\Oidc\CiamScopeRegistry;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;

final class OidcProtocolExtension extends Extension implements PrependExtensionInterface
{
    /**
     * @param list<array<string, mixed>> $configs
     */
    public function load(array $configs, ContainerBuilder $container): void
    {
        $catalog = $this->processCatalog($configs);
        $registry = new CiamScopeRegistry($catalog);

        $container->setParameter('app.oidc.scope_registry', $catalog);
        $container->setParameter('app.oidc.available_scopes', $registry->availableScopes());
        $container->setParameter('app.oidc.openapi_scopes', $registry->openApiScopes());
        $container->setParameter('app.oidc.openapi_api_scopes', $registry->openApiApiScopes());
    }

    public function prepend(ContainerBuilder $container): void
    {
        /** @var list<array<string, mixed>> $configs */
        $configs = $container->getExtensionConfig($this->getAlias());
        $catalog = $this->processCatalog($configs);
        $registry = new CiamScopeRegistry($catalog);
        $container->setParameter('app.oidc.scope_registry', $catalog);
        $container->setParameter('app.oidc.available_scopes', $registry->availableScopes());
        $container->setParameter('app.oidc.openapi_scopes', $registry->openApiScopes());
        $container->setParameter('app.oidc.openapi_api_scopes', $registry->openApiApiScopes());

        $container->prependExtensionConfig('league_oauth2_server', [
            'scopes' => ['available' => $registry->availableScopes()],
        ]);
    }

    /**
     * @param list<array<string, mixed>> $configs
     *
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function processCatalog(array $configs): array
    {
        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(new CiamScopeRegistryConfiguration(), $configs);

        return $catalog;
    }

    public function getAlias(): string
    {
        return 'app_oidc_protocol';
    }
}
