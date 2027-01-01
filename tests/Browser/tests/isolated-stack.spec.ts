import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    externalRequests: string[];
    failedRequests: string[];
    httpErrors: string[];
};

type DeterministicFixtures = {
    sms: { delivery: string; verificationCode: string; liveProvider: boolean };
    manualIpPolicy: { allowedAddress: string; blockedAddress: string; spoofedForwardedFor: string };
    photoStorage: { directory: string; defaultVisibility: string };
    linkedProviderFreshness: {
        provider: string;
        subject: string;
        authTimeOffsetSeconds: number;
        maximumAgeSeconds: number;
        liveProvider: boolean;
    };
    externalServices: string[];
};

const fixtures = JSON.parse(
    readFileSync(new URL('../fixtures/deterministic-fixtures.json', import.meta.url), 'utf8'),
) as DeterministicFixtures;

function collectBrowserDiagnostics(page: Page): BrowserDiagnostics {
    const observed: BrowserDiagnostics = {
        consoleErrors: [],
        externalRequests: [],
        failedRequests: [],
        httpErrors: [],
    };
    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://app:8080').origin;

    page.on('request', (request) => {
        if (new URL(request.url()).origin !== appOrigin) {
            observed.externalRequests.push(request.url());
        }
    });
    page.on('response', (response) => {
        if (response.status() >= 400) {
            const url = new URL(response.url());
            observed.httpErrors.push(`${response.status()} ${response.request().method()} ${url.pathname}`);
        }
    });
    page.on('requestfailed', (request) => {
        const failure = request.failure()?.errorText;
        if (failure === 'net::ERR_ABORTED' && request.isNavigationRequest()) {
            return;
        }

        observed.failedRequests.push(`${failure ?? 'Unknown network failure'} ${request.url()}`);
    });
    page.on('console', (message) => {
        if (message.type() === 'error') {
            observed.consoleErrors.push(`${page.url()}: ${message.text()}`);
        }
    });
    page.on('pageerror', (error) => observed.consoleErrors.push(`${page.url()}: ${error.message}`));

    return observed;
}

function forbiddenPageConsoleError(): string {
    const url = new URL('/admin/accounts', process.env.PLAYWRIGHT_BASE_URL ?? 'http://app:8080');

    return `${url.toString()}: Failed to load resource: the server responded with a status of 403 (Forbidden)`;
}

function assertBrowserDiagnostics(
    observed: BrowserDiagnostics,
    expectedHttpErrors: string[] = [],
    expectedConsoleErrors: string[] = [],
): void {
    expect(observed.consoleErrors).toEqual(expectedConsoleErrors);
    expect(observed.externalRequests).toEqual([]);
    expect(observed.failedRequests).toEqual([]);
    expect(observed.httpErrors).toEqual(expectedHttpErrors);
}

function requiredCredential(name: string): string {
    const value = process.env[name];
    if (!value) {
        throw new Error(`The isolated browser test value ${name} is not configured.`);
    }

    return value;
}

async function signIn(page: Page, email: string, password: string): Promise<void> {
    await page.goto('/signin');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await page.getByRole('textbox', { name: 'Email address' }).fill(email);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('textbox', { name: 'Password' }).fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
}

test('keeps test endpoints, credentials, and provider fixtures isolated', () => {
    const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? '';
    const email = process.env.BROWSER_TEST_ADMIN_EMAIL ?? '';

    expect(baseUrl).toBe('http://identity.test:8080');
    expect(new URL(baseUrl).hostname).toBe('identity.test');
    expect(email).toMatch(/^browser-admin-.*@example\.test$/);
    expect(process.env.BROWSER_TEST_ADMIN_PASSWORD).toBeTruthy();

    for (const secret of ['APP_SECRET', 'DATABASE_URL', 'OAUTH_PRIVATE_KEY', 'OAUTH_ENCRYPTION_KEY']) {
        expect(process.env[secret]).toBeUndefined();
    }

    expect(fixtures.sms).toMatchObject({ delivery: 'captured-only', verificationCode: '246810', liveProvider: false });
    expect(fixtures.manualIpPolicy).toEqual({
        allowedAddress: '192.0.2.44',
        blockedAddress: '198.51.100.27',
        spoofedForwardedFor: '203.0.113.99',
    });
    expect(fixtures.photoStorage).toEqual({
        directory: '/tmp/identity-browser-profile-photos',
        defaultVisibility: 'owner-only',
    });
    expect(fixtures.linkedProviderFreshness).toMatchObject({
        provider: 'fixture-only',
        subject: 'browser-linked-subject',
        authTimeOffsetSeconds: -30,
        maximumAgeSeconds: 300,
        liveProvider: false,
    });
    expect(fixtures.externalServices).toEqual([]);
});

test('shows only this organization\'s accounts to its owner', async ({ page }) => {
    const observed = collectBrowserDiagnostics(page);
    const expectedHttpErrors: string[] = [];
    const expectedConsoleErrors: string[] = [];
    const protectedResponse = await page.goto('/admin/accounts');
    if (new URL(page.url()).pathname === '/admin/accounts') {
        expect(protectedResponse?.status()).toBe(403);
        expectedHttpErrors.push('403 GET /admin/accounts');
        expectedConsoleErrors.push(forbiddenPageConsoleError());
    }

    await signIn(
        page,
        requiredCredential('BROWSER_TEST_ADMIN_EMAIL'),
        requiredCredential('BROWSER_TEST_ADMIN_PASSWORD'),
    );

    await expect(page).toHaveURL(/\/admin\/accounts(?:\?.*)?$/);
    await expect(page.getByRole('heading', { name: 'Organization accounts', exact: true })).toBeVisible();
    const management = page.getByRole('navigation', { name: 'Organization management' });
    await expect(management.getByRole('link', { name: 'Audit retention' })).toHaveAttribute('href', '/admin/accounts/retention');
    await expect(management.getByRole('link', { name: 'Transfer ownership' })).toHaveAttribute('href', '/account/organization/transfers');

    const members = page.getByRole('region', { name: 'Organization members' });
    await expect(members).toBeVisible();
    await expect(members.getByRole('article')).toHaveCount(2);

    const ownerEmail = requiredCredential('BROWSER_TEST_ADMIN_EMAIL');
    const memberEmail = requiredCredential('BROWSER_TEST_ROLE_ONLY_EMAIL');
    const ownerCard = members.getByRole('article').filter({ hasText: ownerEmail });
    const memberCard = members.getByRole('article').filter({ hasText: memberEmail });
    await expect(ownerCard).toContainText('Browser Test User');
    await expect(ownerCard).toContainText('Active');
    await expect(memberCard).toContainText('Browser Role-only Admin');
    await expect(memberCard).toContainText('Active');
    await expect(page.getByText(requiredCredential('BROWSER_TEST_OUTSIDE_OWNER_EMAIL'), { exact: true })).toHaveCount(0);
    await expect(page.getByText(requiredCredential('BROWSER_TEST_OUTSIDE_MEMBER_EMAIL'), { exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Send invitation' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Create account' })).toBeVisible();

    await page.setViewportSize({ width: 375, height: 812 });
    await expect(members).toBeVisible();
    await expect(ownerCard).toBeVisible();
    const documentWidth = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
    }));
    expect(documentWidth.scrollWidth).toBeLessThanOrEqual(documentWidth.clientWidth);

    assertBrowserDiagnostics(observed, expectedHttpErrors, expectedConsoleErrors);
});

test('shows only the organization owner contact to a signed-in non-owner', async ({ page }) => {
    const observed = collectBrowserDiagnostics(page);
    const email = requiredCredential('BROWSER_TEST_ROLE_ONLY_EMAIL');
    const password = requiredCredential('BROWSER_TEST_ROLE_ONLY_PASSWORD');
    const ownerEmail = requiredCredential('BROWSER_TEST_ADMIN_EMAIL');

    await signIn(page, email, password);
    await expect(page).toHaveURL(/\/account\/profile$/);

    const response = await page.goto('/admin/accounts');
    expect(response?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Your organization contact', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: ownerEmail })).toHaveAttribute('href', `mailto:${ownerEmail}`);
    await expect(page.getByText('Read-only directory')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Organization accounts', exact: true })).toHaveCount(0);
    await expect(page.getByRole('table', { name: 'Organization account directory' })).toHaveCount(0);
    const contact = page.getByRole('region', { name: 'Your organization contact' });
    await expect(contact.getByText('Browser Role-only Admin', { exact: true })).toHaveCount(0);
    await expect(contact.getByRole('button')).toHaveCount(0);
    await expect(contact.locator('form, input, select, textarea')).toHaveCount(0);

    assertBrowserDiagnostics(observed);
});