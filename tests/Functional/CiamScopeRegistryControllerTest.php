<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Response;

final class CiamScopeRegistryControllerTest extends WebTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
    }

    public function testPublishesEnabledApiScopesWithStrongCacheValidation(): void
    {
        $client = static::createClient();
        $client->request('GET', '/.well-known/ciam-scope-registry.json');

        $response = $client->getResponse();
        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertSame('application/json', $response->headers->get('Content-Type'));
        self::assertPublicCacheHeaders($response);
        self::assertFalse($response->headers->has('Set-Cookie'));

        $content = (string) $response->getContent();
        $etag = $response->headers->get('ETag');
        self::assertIsString($etag);
        self::assertSame(sprintf('"%s"', hash('sha256', $content)), $etag);
        self::assertMatchesRegularExpression('/\A"[a-f0-9]{64}"\z/', $etag);

        $registry = json_decode($content, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame([
            'applications' => [
                [
                    'app_key' => 'app_a',
                    'audience' => 'https://api.app-a.example',
                    'display_name' => 'Application A API',
                    'scopes' => [
                        'appA.users.ALL' => [
                            'action' => 'ALL',
                            'description' => 'Read and create users.',
                            'operation_ids' => ['users.READ', 'users.CREATE'],
                        ],
                        'appA.users.CREATE' => [
                            'action' => 'CREATE',
                            'description' => 'Create users.',
                            'operation_ids' => ['users.CREATE'],
                        ],
                        'appA.users.READ' => [
                            'action' => 'READ',
                            'description' => 'Read users.',
                            'operation_ids' => ['users.READ'],
                        ],
                    ],
                ],
                [
                    'app_key' => 'app_b',
                    'audience' => 'https://api.app-b.example',
                    'display_name' => 'Application B API',
                    'scopes' => [
                        'appB.orders.READ' => [
                            'action' => 'READ',
                            'description' => 'Read orders.',
                            'operation_ids' => ['orders.READ'],
                        ],
                    ],
                ],
            ],
            'version' => 1,
        ], $registry);

        self::assertStringNotContainsString('api:read', $content);
        self::assertStringNotContainsString('api:write', $content);
        self::assertStringNotContainsString('scope_namespace', $content);
        foreach (['identity_scopes', 'clients', 'callbacks', 'organizations', 'tenants', 'credentials', 'secrets', 'audit', 'config'] as $privateField) {
            self::assertStringNotContainsString($privateField, $content);
        }

        $client->request(
            'GET',
            '/.well-known/ciam-scope-registry.json',
            server: ['HTTP_IF_NONE_MATCH' => $etag],
        );
        $notModified = $client->getResponse();

        self::assertSame(Response::HTTP_NOT_MODIFIED, $notModified->getStatusCode());
        self::assertSame('', $notModified->getContent());
        self::assertSame($etag, $notModified->headers->get('ETag'));
        self::assertPublicCacheHeaders($notModified);
        self::assertFalse($notModified->headers->has('Set-Cookie'));
    }

    private static function assertPublicCacheHeaders(Response $response): void
    {
        $directives = array_map('trim', explode(',', (string) $response->headers->get('Cache-Control')));
        sort($directives);

        self::assertSame(['max-age=300', 'public'], $directives);
    }
}
