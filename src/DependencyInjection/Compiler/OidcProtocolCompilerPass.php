<?php

declare(strict_types=1);

namespace App\DependencyInjection\Compiler;

use App\Oidc\OfflineAwareAuthCodeGrant;
use App\Oidc\RefreshTokenReplayGuard;
use App\Oidc\RevocableRefreshTokenGrant;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

final class OidcProtocolCompilerPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if ($container->hasDefinition('league.oauth2_server.grant.auth_code')) {
            $container->getDefinition('league.oauth2_server.grant.auth_code')
                ->setClass(OfflineAwareAuthCodeGrant::class);
        }

        if ($container->hasDefinition('league.oauth2_server.grant.refresh_token')) {
            $encryptionKeyType = $container->resolveEnvPlaceholders(
                $container->getParameter('league.oauth2_server.encryption_key.type'),
                true,
            );
            $encryptionKey = $encryptionKeyType === 'defuse'
                ? new Reference('league.oauth2_server.defuse_key')
                : $container->getParameter('league.oauth2_server.encryption_key');

            $container->getDefinition('league.oauth2_server.grant.refresh_token')
                ->setClass(RevocableRefreshTokenGrant::class)
                ->setArgument(1, new Reference(RefreshTokenReplayGuard::class))
                ->addMethodCall('setEncryptionKey', [$encryptionKey]);
        }
    }
}
