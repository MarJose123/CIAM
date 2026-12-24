<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Response;

final class ErrorPageTest extends WebTestCase
{
    private KernelBrowser $client;

    protected function setUp(): void
    {
        parent::setUp();
        $this->client = static::createClient();
    }

    public function testForbiddenErrorUsesSafeBrandedPage(): void
    {
        $this->assertErrorPage(
            '/__test/errors/403',
            Response::HTTP_FORBIDDEN,
            '403 | Forbidden',
            'Access denied',
            'You do not have permission to access this page.',
        );
    }

    public function testNotFoundErrorUsesSafeBrandedPage(): void
    {
        $this->assertErrorPage(
            '/__test/errors/404',
            Response::HTTP_NOT_FOUND,
            '404 | Not Found',
            'Page not found',
            'We could not find the page you requested.',
        );
    }

    public function testRateLimitedErrorUsesSafeBrandedPage(): void
    {
        $this->assertErrorPage(
            '/__test/errors/429',
            Response::HTTP_TOO_MANY_REQUESTS,
            '429 | Too Many Requests',
            'Too many requests',
            'Please wait a moment before trying again.',
        );
    }

    public function testUnexpectedExceptionUsesSafeGenericPage(): void
    {
        $this->assertErrorPage(
            '/__test/errors/500',
            Response::HTTP_INTERNAL_SERVER_ERROR,
            '500 | Internal Server Error',
            'Something went wrong',
            'We could not complete your request. Please try again later.',
        );
    }

    public function testServiceUnavailableUsesActualStatusOnGenericPage(): void
    {
        $this->assertErrorPage(
            '/__test/errors/503',
            Response::HTTP_SERVICE_UNAVAILABLE,
            '503 | Service Unavailable',
            'Something went wrong',
            'We could not complete your request. Please try again later.',
        );
    }

    private function assertErrorPage(
        string $path,
        int $statusCode,
        string $status,
        string $heading,
        string $message,
    ): void {
        $this->client->request('GET', $path);

        self::assertResponseStatusCodeSame($statusCode);
        self::assertSelectorExists('main#main-content');
        self::assertSelectorExists('a.skip-link[href="#main-content"]');
        self::assertSelectorExists('section[aria-labelledby="error-page-title"]');
        self::assertSelectorTextContains('section', $status);
        self::assertSelectorTextContains('h1#error-page-title', $heading);
        self::assertSelectorTextContains('section', $message);

        $content = (string) $this->client->getResponse()->getContent();
        self::assertStringNotContainsString('This is a sample exception.', $content);
        self::assertStringNotContainsString('ErrorController', $content);
        self::assertStringNotContainsString('Stack trace', $content);
        self::assertStringNotContainsString('#0 ', $content);
    }
}
