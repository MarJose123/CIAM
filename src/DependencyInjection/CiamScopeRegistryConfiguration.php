<?php

declare(strict_types=1);

namespace App\DependencyInjection;

use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;

final class CiamScopeRegistryConfiguration implements ConfigurationInterface
{
    private const ACTIONS = ['ALL', 'READ', 'CREATE', 'UPDATE', 'DELETE', 'WRITE', 'ADMIN', 'CUSTOM'];

    private const GRANT_TYPES = ['authorization_code', 'client_credentials'];

    private const IDENTITY_SCOPES = ['openid', 'profile', 'email', 'offline_access'];

    private const IDENTITY_CLAIMS = ['sub', 'name', 'email', 'given_name', 'family_name'];

    /**
     * @return TreeBuilder<'array'>
     */
    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder('app_oidc_protocol');
        $rootNode = $treeBuilder->getRootNode();

        $rootNode
            ->children()
                ->integerNode('version')
                    ->isRequired()
                ->end()
                ->arrayNode('identity_scopes')
                    ->isRequired()
                    ->requiresAtLeastOneElement()
                    ->useAttributeAsKey('scope')
                    ->arrayPrototype()
                        ->children()
                            ->arrayNode('grants')
                                ->isRequired()
                                ->requiresAtLeastOneElement()
                                ->stringPrototype()
                                    ->cannotBeEmpty()
                                ->end()
                            ->end()
                            ->arrayNode('claims')
                                ->stringPrototype()
                                    ->cannotBeEmpty()
                                ->end()
                                ->defaultValue([])
                            ->end()
                            ->booleanNode('consent_required')
                                ->defaultFalse()
                            ->end()
                            ->stringNode('description')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('applications')
                    ->isRequired()
                    ->requiresAtLeastOneElement()
                    ->useAttributeAsKey('app_key')
                    ->arrayPrototype()
                        ->children()
                            ->stringNode('display_name')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                            ->stringNode('scope_namespace')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                            ->stringNode('audience')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                            ->arrayNode('scopes')
                                ->isRequired()
                                ->requiresAtLeastOneElement()
                                ->useAttributeAsKey('scope')
                                ->arrayPrototype()
                                    ->children()
                                        ->booleanNode('enabled')
                                            ->isRequired()
                                        ->end()
                                        ->enumNode('action')
                                            ->values(self::ACTIONS)
                                            ->isRequired()
                                        ->end()
                                        ->arrayNode('operation_ids')
                                            ->isRequired()
                                            ->requiresAtLeastOneElement()
                                            ->stringPrototype()
                                                ->cannotBeEmpty()
                                            ->end()
                                        ->end()
                                        ->arrayNode('grants')
                                            ->isRequired()
                                            ->requiresAtLeastOneElement()
                                            ->stringPrototype()
                                                ->cannotBeEmpty()
                                            ->end()
                                        ->end()
                                        ->stringNode('description')
                                            ->isRequired()
                                            ->cannotBeEmpty()
                                        ->end()
                                    ->end()
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('legacy_scopes')
                    ->defaultValue([])
                    ->useAttributeAsKey('scope')
                    ->arrayPrototype()
                        ->children()
                            ->booleanNode('enabled')
                                ->isRequired()
                            ->end()
                            ->stringNode('audience')
                                ->isRequired()
                                ->cannotBeEmpty()
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end();

        $rootNode
            ->validate()
                ->always(static fn (array $config): array => self::validateCatalog($config))
                ->end()
            ->end();

        return $treeBuilder;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function validateCatalog(array $config): array
    {
        $version = $config['version'] ?? null;
        if (!is_int($version) || $version < 1) {
            self::invalid('The CIAM scope registry version must be a positive integer.');
        }

        $identityScopes = $config['identity_scopes'] ?? null;
        if (!is_array($identityScopes) || array_diff(self::IDENTITY_SCOPES, array_keys($identityScopes)) !== [] || array_diff(array_keys($identityScopes), self::IDENTITY_SCOPES) !== []) {
            self::invalid('The identity scope catalog must define exactly openid, profile, email, and offline_access.');
        }

        $scopeIds = [];
        foreach ($identityScopes as $identifier => $scope) {
            if (!is_string($identifier) || !is_array($scope)) {
                self::invalid('Identity scopes must be keyed by exact scope IDs.');
            }
            self::validateDescription($scope['description'] ?? null, $identifier);
            self::validateGrantList($scope['grants'] ?? null, $identifier);
            self::validateIdentityClaims($scope['claims'] ?? null, $identifier);
            $scopeIds[$identifier] = true;
        }

        $openidClaims = $identityScopes['openid']['claims'] ?? null;
        if (!is_array($openidClaims) || !in_array('sub', $openidClaims, true)) {
            self::invalid('The openid scope must include the sub claim.');
        }

        $applications = $config['applications'] ?? null;
        if (!is_array($applications)) {
            self::invalid('The API application catalog must be a mapping.');
        }

        $namespaces = [];
        $audiences = [];
        foreach ($applications as $appKey => $application) {
            if (!is_string($appKey) || preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $appKey) !== 1 || !is_array($application)) {
                self::invalid('API application keys must be lowercase identifiers of at most 64 characters.');
            }

            $displayName = $application['display_name'] ?? null;
            if (!is_string($displayName) || trim($displayName) === '') {
                self::invalid('API application display names must not be empty.');
            }

            $namespace = $application['scope_namespace'] ?? null;
            if (!is_string($namespace) || preg_match('/\A[A-Za-z][A-Za-z0-9_-]*\z/', $namespace) !== 1 || isset($namespaces[$namespace])) {
                self::invalid('API scope namespaces must be valid and unique.');
            }
            $namespaces[$namespace] = true;

            $audience = $application['audience'] ?? null;
            if (!is_string($audience) || !self::isHttpsAudience($audience) || isset($audiences[$audience])) {
                self::invalid('API audiences must be unique absolute HTTPS URIs without user information or fragments.');
            }
            $audiences[$audience] = true;

            $scopes = $application['scopes'] ?? null;
            if (!is_array($scopes)) {
                self::invalid('Every API application must define a scope mapping.');
            }

            foreach ($scopes as $identifier => $scope) {
                if (!is_string($identifier) || !is_array($scope) || isset($scopeIds[$identifier])) {
                    self::invalid('API scope IDs must be unique exact identifiers.');
                }
                $scopeIds[$identifier] = true;

                if (preg_match('/\A([A-Za-z][A-Za-z0-9_-]*)\.([A-Za-z][A-Za-z0-9_-]*)\.(ALL|READ|CREATE|UPDATE|DELETE|WRITE|ADMIN|CUSTOM)\z/', $identifier, $matches) !== 1) {
                    self::invalid(sprintf('The API scope ID "%s" has an invalid format.', $identifier));
                }

                $action = $scope['action'] ?? null;
                if ($matches[1] !== $namespace || $matches[3] !== $action) {
                    self::invalid(sprintf('The API scope ID "%s" must match its namespace and action.', $identifier));
                }

                self::validateGrantList($scope['grants'] ?? null, $identifier);
                self::validateOperationIds($scope['operation_ids'] ?? null, $identifier);
                self::validateDescription($scope['description'] ?? null, $identifier);
            }
        }

        $legacyScopes = $config['legacy_scopes'] ?? null;
        $expectedLegacyScopes = ['api:read', 'api:write'];
        if (!is_array($legacyScopes) || array_diff($expectedLegacyScopes, array_keys($legacyScopes)) !== [] || array_diff(array_keys($legacyScopes), $expectedLegacyScopes) !== []) {
            self::invalid('The legacy scope catalog must contain only api:read and api:write.');
        }

        foreach ($legacyScopes as $identifier => $scope) {
            if (!is_array($scope) || ($scope['enabled'] ?? null) !== false || ($scope['audience'] ?? null) !== 'urn:centralized-identity:api') {
                self::invalid(sprintf('Legacy scope "%s" must remain disabled and mapped to its legacy audience.', (string) $identifier));
            }
        }

        return $config;
    }

    private static function isHttpsAudience(string $audience): bool
    {
        $parts = parse_url($audience);

        return filter_var($audience, FILTER_VALIDATE_URL) !== false
            && is_array($parts)
            && strtolower((string) ($parts['scheme'] ?? '')) === 'https'
            && is_string($parts['host'] ?? null)
            && $parts['host'] !== ''
            && !array_key_exists('user', $parts)
            && !array_key_exists('pass', $parts)
            && !array_key_exists('fragment', $parts);
    }

    private static function validateDescription(mixed $description, string $scopeIdentifier): void
    {
        if (!is_string($description) || trim($description) === '' || preg_match('/<[^>]*>/', $description) === 1 || preg_match('/\p{C}/u', $description) === 1) {
            self::invalid(sprintf('The description for "%s" must be 1–240 characters of plain text.', $scopeIdentifier));
        }

        $length = preg_match_all('/./us', $description);
        if ($length === false || $length < 1 || $length > 240) {
            self::invalid(sprintf('The description for "%s" must be 1–240 characters of plain text.', $scopeIdentifier));
        }
    }

    private static function validateGrantList(mixed $grants, string $scopeIdentifier): void
    {
        self::validateStringList($grants, 'grants for '.$scopeIdentifier);
        if (!is_array($grants)) {
            self::invalid(sprintf('The grants for "%s" must be a list.', $scopeIdentifier));
        }

        foreach ($grants as $grant) {
            if (!is_string($grant) || !in_array($grant, self::GRANT_TYPES, true)) {
                self::invalid(sprintf('The grants for "%s" contain an unsupported initial grant type.', $scopeIdentifier));
            }
        }
    }

    private static function validateIdentityClaims(mixed $claims, string $scopeIdentifier): void
    {
        self::validateStringList($claims, 'claims for '.$scopeIdentifier, allowEmpty: true);
        if (!is_array($claims)) {
            self::invalid(sprintf('The claims for "%s" must be a list.', $scopeIdentifier));
        }

        foreach ($claims as $claim) {
            if (!is_string($claim) || !in_array($claim, self::IDENTITY_CLAIMS, true)) {
                self::invalid(sprintf('The claims for "%s" contain an unsupported claim.', $scopeIdentifier));
            }
        }
    }

    private static function validateOperationIds(mixed $operationIds, string $scopeIdentifier): void
    {
        self::validateStringList($operationIds, 'operation IDs for '.$scopeIdentifier);
        if (!is_array($operationIds) || $operationIds === []) {
            self::invalid(sprintf('The operation IDs for "%s" must be a non-empty list.', $scopeIdentifier));
        }

        $seen = [];
        foreach ($operationIds as $operationId) {
            if (!is_string($operationId) || str_contains($operationId, '*') || isset($seen[$operationId])) {
                self::invalid(sprintf('The operation IDs for "%s" must be exact and duplicate-free.', $scopeIdentifier));
            }
            $seen[$operationId] = true;
        }
    }

    private static function validateStringList(mixed $values, string $context, bool $allowEmpty = false): void
    {
        if (!is_array($values) || !array_is_list($values) || (!$allowEmpty && $values === [])) {
            self::invalid(sprintf('The %s must be a %s list.', $context, $allowEmpty ? 'valid' : 'non-empty'));
        }

        $seen = [];
        foreach ($values as $value) {
            if (!is_string($value) || trim($value) === '' || isset($seen[$value])) {
                self::invalid(sprintf('The %s must contain non-empty, duplicate-free strings.', $context));
            }
            $seen[$value] = true;
        }
    }

    private static function invalid(string $message): never
    {
        throw new InvalidConfigurationException($message);
    }
}
