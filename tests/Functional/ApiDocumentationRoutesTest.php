<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Kernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Router;

final class ApiDocumentationRoutesTest extends WebTestCase
{
    public function testDocumentationServiceIsAvailableButRoutesAreNotRegisteredInTest(): void
    {
        $client = static::createClient();
        $container = $client->getContainer();

        self::assertTrue($container->has('nelmio_api_doc.generator'));

        $router = $container->get('router');
        self::assertInstanceOf(Router::class, $router);
        self::assertNull($router->getRouteCollection()->get('nelmio_api_doc_scalar'));
        self::assertNull($router->getRouteCollection()->get('nelmio_api_doc_json'));
    }

    public function testDevelopmentRoutesServeGeneratedOpenApiAndScalar(): void
    {
        $kernel = new Kernel('dev', true);
        $kernel->boot();

        try {
            $httpKernel = $kernel->getContainer()->get('http_kernel');
            self::assertInstanceOf(HttpKernelInterface::class, $httpKernel);

            $jsonResponse = $httpKernel->handle(Request::create('/api/doc.json'));
            self::assertSame(Response::HTTP_OK, $jsonResponse->getStatusCode());
            $document = json_decode((string) $jsonResponse->getContent(), true, flags: JSON_THROW_ON_ERROR);
            self::assertIsArray($document);
            self::assertSame('3.1.0', $document['openapi'] ?? null);
            $paths = $document['paths'] ?? null;
            self::assertIsArray($paths);
            self::assertArrayHasKey('/api/identity/signup', $paths);
            $scopeRegistryPath = $paths['/.well-known/ciam-scope-registry.json'] ?? null;
            self::assertIsArray($scopeRegistryPath);
            $scopeRegistryGet = $scopeRegistryPath['get'] ?? null;
            self::assertIsArray($scopeRegistryGet);
            $scopeRegistryResponses = $scopeRegistryGet['responses'] ?? null;
            self::assertIsArray($scopeRegistryResponses);
            self::assertArrayHasKey('200', $scopeRegistryResponses);
            self::assertArrayHasKey('304', $scopeRegistryResponses);
            $scopeRegistryResponse = $scopeRegistryResponses['200'] ?? null;
            self::assertIsArray($scopeRegistryResponse);
            $scopeRegistryContent = $scopeRegistryResponse['content'] ?? null;
            self::assertIsArray($scopeRegistryContent);
            self::assertArrayHasKey('application/json', $scopeRegistryContent);
            $scopeRegistryJson = $scopeRegistryContent['application/json'] ?? null;
            self::assertIsArray($scopeRegistryJson);
            $scopeRegistryJsonSchema = $scopeRegistryJson['schema'] ?? null;
            self::assertIsArray($scopeRegistryJsonSchema);
            self::assertSame(['version', 'applications'], $scopeRegistryJsonSchema['required'] ?? null);
            $scopeRegistryProperties = $scopeRegistryJsonSchema['properties'] ?? null;
            self::assertIsArray($scopeRegistryProperties);
            $scopeRegistryApplications = $scopeRegistryProperties['applications'] ?? null;
            self::assertIsArray($scopeRegistryApplications);
            self::assertSame('array', $scopeRegistryApplications['type'] ?? null);
            $scopeRegistryApplication = $scopeRegistryApplications['items'] ?? null;
            self::assertIsArray($scopeRegistryApplication);
            self::assertSame(
                ['app_key', 'display_name', 'audience', 'scopes'],
                $scopeRegistryApplication['required'] ?? null,
            );
            $scopeRegistryApplicationProperties = $scopeRegistryApplication['properties'] ?? null;
            self::assertIsArray($scopeRegistryApplicationProperties);
            self::assertArrayHasKey('app_key', $scopeRegistryApplicationProperties);
            self::assertArrayHasKey('display_name', $scopeRegistryApplicationProperties);
            self::assertArrayHasKey('audience', $scopeRegistryApplicationProperties);
            $scopeRegistryScopes = $scopeRegistryApplicationProperties['scopes'] ?? null;
            self::assertIsArray($scopeRegistryScopes);
            $scopeRegistryScope = $scopeRegistryScopes['additionalProperties'] ?? null;
            self::assertIsArray($scopeRegistryScope);
            self::assertSame(
                ['action', 'operation_ids', 'description'],
                $scopeRegistryScope['required'] ?? null,
            );
            $signupPath = $paths['/api/identity/signup'] ?? null;
            self::assertIsArray($signupPath);
            $signup = $signupPath['post'] ?? null;
            self::assertIsArray($signup);
            $signupSummary = $signup['summary'] ?? null;
            self::assertIsString($signupSummary);
            self::assertStringContainsString('configured policy consent', $signupSummary);
            $signupDescription = $signup['description'] ?? null;
            self::assertIsString($signupDescription);
            self::assertStringContainsString('Missing policy configuration', $signupDescription);
            $signupResponses = $signup['responses'] ?? null;
            self::assertIsArray($signupResponses);
            self::assertArrayNotHasKey('503', $signupResponses);
            $invitationPath = $paths['/api/identity/invitations/accept'] ?? null;
            self::assertIsArray($invitationPath);
            $invitationAcceptance = $invitationPath['post'] ?? null;
            self::assertIsArray($invitationAcceptance);
            $invitationResponses = $invitationAcceptance['responses'] ?? null;
            self::assertIsArray($invitationResponses);
            $invitationUnavailableResponse = $invitationResponses['503'] ?? null;
            self::assertIsArray($invitationUnavailableResponse);
            self::assertSame(
                'Invitation acceptance is unavailable until valid Terms and Privacy policy URLs are configured.',
                $invitationUnavailableResponse['description'] ?? null,
            );
            self::assertArrayHasKey('/authorize', $paths);
            $authorizationPath = $paths['/authorize'] ?? null;
            self::assertIsArray($authorizationPath);
            $authorizationGet = $authorizationPath['get'] ?? null;
            self::assertIsArray($authorizationGet);
            $authorizationParameters = $authorizationGet['parameters'] ?? null;
            self::assertIsArray($authorizationParameters);
            $scopeParameter = null;
            foreach ($authorizationParameters as $parameter) {
                if (is_array($parameter) && ($parameter['name'] ?? null) === 'scope') {
                    $scopeParameter = $parameter;
                    break;
                }
            }
            self::assertIsArray($scopeParameter);
            $scopeSchema = $scopeParameter['schema'] ?? null;
            self::assertIsArray($scopeSchema);
            self::assertSame('openid,profile,offline_access', $scopeSchema['example'] ?? null);
            $scopeDescription = $scopeParameter['description'] ?? null;
            self::assertIsString($scopeDescription);
            self::assertStringContainsString('Comma-delimited', $scopeDescription);
            self::assertStringNotContainsString('legacy space-delimited', $scopeDescription);
            $authorizationResponses = $authorizationGet['responses'] ?? null;
            self::assertIsArray($authorizationResponses);
            $unauthorizedResponse = $authorizationResponses['401'] ?? null;
            self::assertIsArray($unauthorizedResponse);
            self::assertSame(
                'Invalid or inactive client, or unregistered redirect URI. Returns a branded HTML error page.',
                $unauthorizedResponse['description'] ?? null,
            );
            $unauthorizedContent = $unauthorizedResponse['content'] ?? null;
            self::assertIsArray($unauthorizedContent);
            self::assertArrayHasKey('text/html', $unauthorizedContent);
            $badRequestResponse = $authorizationResponses['400'] ?? null;
            self::assertIsArray($badRequestResponse);
            self::assertSame('Invalid authorization request.', $badRequestResponse['description'] ?? null);
            self::assertArrayHasKey('/token', $paths);
            $tokenPath = $paths['/token'] ?? null;
            self::assertIsArray($tokenPath);
            $tokenPost = $tokenPath['post'] ?? null;
            self::assertIsArray($tokenPost);
            $tokenDescription = $tokenPost['description'] ?? null;
            self::assertIsString($tokenDescription);
            self::assertStringContainsString('client_secret_basic', $tokenDescription);
            self::assertStringNotContainsString('client_secret_post', $tokenDescription);
            $tokenResponses = $tokenPost['responses'] ?? null;
            self::assertIsArray($tokenResponses);
            self::assertArrayHasKey('429', $tokenResponses);
            self::assertArrayHasKey('503', $tokenResponses);
            $tokenRateLimitedResponse = $tokenResponses['429'] ?? null;
            self::assertIsArray($tokenRateLimitedResponse);
            $tokenRateLimitHeaders = $tokenRateLimitedResponse['headers'] ?? null;
            self::assertIsArray($tokenRateLimitHeaders);
            self::assertArrayHasKey('Retry-After', $tokenRateLimitHeaders);
            self::assertArrayHasKey('Cache-Control', $tokenRateLimitHeaders);
            self::assertArrayHasKey('Pragma', $tokenRateLimitHeaders);
            self::assertArrayHasKey('/revoke', $paths);
            $revokePath = $paths['/revoke'];
            self::assertIsArray($revokePath);
            $revokePost = $revokePath['post'] ?? null;
            self::assertIsArray($revokePost);
            $revokeResponses = $revokePost['responses'] ?? null;
            self::assertIsArray($revokeResponses);
            self::assertArrayHasKey('429', $revokeResponses);
            self::assertArrayHasKey('503', $revokeResponses);
            $revokeRateLimitedResponse = $revokeResponses['429'] ?? null;
            self::assertIsArray($revokeRateLimitedResponse);
            $revokeRateLimitHeaders = $revokeRateLimitedResponse['headers'] ?? null;
            self::assertIsArray($revokeRateLimitHeaders);
            self::assertArrayHasKey('Retry-After', $revokeRateLimitHeaders);
            self::assertArrayHasKey('Cache-Control', $revokeRateLimitHeaders);
            self::assertArrayHasKey('Pragma', $revokeRateLimitHeaders);
            self::assertArrayNotHasKey('/device-code', $paths);

            $container = $kernel->getContainer();
            $availableScopes = $container->getParameter('app.oidc.available_scopes');
            self::assertIsArray($availableScopes);
            $openApiScopes = $container->getParameter('app.oidc.openapi_scopes');
            self::assertIsArray($openApiScopes);
            self::assertSame(
                'Authenticate the end user and share a stable subject identifier.',
                $openApiScopes['openid'] ?? null,
            );
            $openApiApiScopes = $container->getParameter('app.oidc.openapi_api_scopes');
            self::assertIsArray($openApiApiScopes);
            self::assertSame('Read users.', $openApiApiScopes['appA.users.READ'] ?? null);
            $components = $document['components'] ?? null;
            self::assertIsArray($components);
            $schemas = $components['schemas'] ?? null;
            self::assertIsArray($schemas);
            $userInfoSchema = $schemas['UserInfo'] ?? null;
            self::assertIsArray($userInfoSchema);
            $userInfoProperties = $userInfoSchema['properties'] ?? null;
            self::assertIsArray($userInfoProperties);
            foreach (['sub', 'name', 'email', 'given_name', 'family_name'] as $claim) {
                self::assertArrayHasKey($claim, $userInfoProperties);
            }
            $signupSchema = $schemas['SignupRequest'] ?? null;
            self::assertIsArray($signupSchema);
            $signupProperties = $signupSchema['properties'] ?? null;
            self::assertIsArray($signupProperties);
            $signupRequired = $signupSchema['required'] ?? null;
            self::assertIsArray($signupRequired);
            foreach (['email', 'password', 'given_name', 'family_name'] as $property) {
                self::assertArrayHasKey($property, $signupProperties);
                self::assertContains($property, $signupRequired);
            }
            foreach ([
                'terms_policy_identifier',
                'terms_policy_version',
                'privacy_policy_identifier',
                'privacy_policy_version',
            ] as $property) {
                self::assertArrayNotHasKey($property, $signupProperties);
            }
            foreach ([
                'terms_accepted',
                'terms_policy_url',
                'privacy_accepted',
                'privacy_policy_url',
            ] as $property) {
                self::assertArrayHasKey($property, $signupProperties);
                self::assertNotContains($property, $signupRequired);
            }
            $invitationSchema = $schemas['AcceptInvitationRequest'] ?? null;
            self::assertIsArray($invitationSchema);
            $invitationProperties = $invitationSchema['properties'] ?? null;
            self::assertIsArray($invitationProperties);
            $invitationRequired = $invitationSchema['required'] ?? null;
            self::assertIsArray($invitationRequired);
            foreach ([
                'token',
                'password',
                'given_name',
                'family_name',
                'terms_accepted',
                'terms_policy_url',
                'privacy_accepted',
                'privacy_policy_url',
            ] as $property) {
                self::assertArrayHasKey($property, $invitationProperties);
                self::assertContains($property, $invitationRequired);
            }
            foreach ([
                'terms_policy_identifier',
                'terms_policy_version',
                'privacy_policy_identifier',
                'privacy_policy_version',
            ] as $property) {
                self::assertArrayNotHasKey($property, $invitationProperties);
            }
            $openIdConfiguration = $schemas['OpenIdConfiguration'] ?? null;
            self::assertIsArray($openIdConfiguration);
            $properties = $openIdConfiguration['properties'] ?? null;
            self::assertIsArray($properties);
            $scopesSupported = $properties['scopes_supported'] ?? null;
            self::assertIsArray($scopesSupported);
            $items = $scopesSupported['items'] ?? null;
            self::assertIsArray($items);
            $advertisedScopes = $items['enum'] ?? null;
            self::assertSame($availableScopes, $advertisedScopes);
            $securitySchemes = $components['securitySchemes'] ?? null;
            self::assertIsArray($securitySchemes);
            $oidcSecurityScheme = $securitySchemes['oidc'] ?? null;
            self::assertIsArray($oidcSecurityScheme);
            $flows = $oidcSecurityScheme['flows'] ?? null;
            self::assertIsArray($flows);
            $authorizationCode = $flows['authorizationCode'] ?? null;
            self::assertIsArray($authorizationCode);
            $authorizationScopes = $authorizationCode['scopes'] ?? null;
            self::assertIsArray($authorizationScopes);
            self::assertSame($availableScopes, array_keys($authorizationScopes));

            $scalarResponse = $httpKernel->handle(Request::create('/api/doc'));
            self::assertSame(Response::HTTP_OK, $scalarResponse->getStatusCode());
            self::assertStringContainsString('scalar', strtolower((string) $scalarResponse->getContent()));
        } finally {
            $kernel->shutdown();
        }
    }
}
