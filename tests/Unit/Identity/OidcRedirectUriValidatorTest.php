<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\OidcRedirectUriValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OidcRedirectUriValidatorTest extends TestCase
{
    public function testAcceptsExactHttpsArrayAndLocalLoopbackCallback(): void
    {
        $validator = new OidcRedirectUriValidator();

        self::assertSame(
            ['https://app.example.test/oidc/callback?deployment=one'],
            $validator->fromList(['https://app.example.test/oidc/callback?deployment=one'], true),
        );
        self::assertSame(
            ['http://localhost:3000/oidc/callback'],
            $validator->fromList(['http://localhost:3000/oidc/callback'], false),
        );
    }

    public function testRejectsNonListCallbackConfiguration(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        (new OidcRedirectUriValidator())->fromList('https://app.example.test/callback', true);
    }

    /** @param array<mixed> $redirectUris */
    #[DataProvider('invalidCallbacks')]
    public function testRejectsInvalidOrUnsafeCallbackConfiguration(array $redirectUris, bool $production): void
    {
        $this->expectException(\InvalidArgumentException::class);

        (new OidcRedirectUriValidator())->fromList($redirectUris, $production);
    }

    /** @return iterable<string, array{array<mixed>, bool}> */
    public static function invalidCallbacks(): iterable
    {
        yield 'empty list' => [[], true];
        yield 'associative map instead of list' => [['callback' => 'https://app.example.test/callback'], true];
        yield 'wildcard' => [['https://*.example.test/callback'], true];
        yield 'production http' => [['http://localhost/callback'], true];
        yield 'remote development http' => [['http://app.example.test/callback'], false];
        yield 'fragment' => [['https://app.example.test/callback#fragment'], true];
        yield 'userinfo' => [['https://user@app.example.test/callback'], true];
        yield 'malformed URI' => [['https://app.example.test/callback path'], true];
        yield 'duplicate' => [['https://app.example.test/callback', 'https://app.example.test/callback'], true];
        yield 'non-string value' => [[123], true];
    }
}
