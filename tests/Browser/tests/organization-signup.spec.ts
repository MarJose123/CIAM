import { randomUUID } from 'node:crypto';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    externalRequests: string[];
    failedRequests: string[];
    httpErrors: string[];
};

test.use({ trace: 'off' });

function safeUrl(value: string): string {
    const url = new URL(value);
    const pathname = url.pathname.replace(/^\/verify-email\/[^/]+$/, '/verify-email/[redacted]');

    return `${url.origin}${pathname}`;
}

function safeMessage(value: string): string {
    return value.replace(/\/verify-email\/[^\s"'<>]+/g, '/verify-email/[redacted]');
}

function collectDiagnostics(context: BrowserContext, observed: BrowserDiagnostics, appOrigin: string): void {
    context.on('page', (page: Page) => {
        page.on('console', (message) => {
            if (message.type() === 'error') {
                observed.consoleErrors.push(safeMessage(message.text()));
            }
        });
        page.on('pageerror', (error) => observed.consoleErrors.push(safeMessage(error.message)));
    });
    context.on('request', (request) => {
        const url = new URL(request.url());
        if (url.origin !== appOrigin) {
            observed.externalRequests.push(url.origin);
        }
    });
    context.on('response', (response) => {
        if (response.status() >= 400) {
            observed.httpErrors.push(`${response.status()} ${response.request().method()} ${safeUrl(response.url())}`);
        }
    });
    context.on('requestfailed', (request) => {
        const failure = request.failure()?.errorText;
        if (failure && failure !== 'net::ERR_ABORTED') {
            observed.failedRequests.push(`${failure} ${request.method()} ${safeUrl(request.url())}`);
        }
    });
}

async function signIn(page: Page, email: string, password: string): Promise<void> {
    await page.goto('/signin');
    await page.getByRole('textbox', { name: 'Email address' }).fill(email);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('textbox', { name: 'Password' }).fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/account\/profile$/);
}

async function issueVerificationToken(page: Page, email: string): Promise<string> {
    return page.evaluate(async (applicantEmail) => {
        const clockResponse = await fetch('/_test/clock', { headers: { Accept: 'application/json' } });
        if (!clockResponse.ok) {
            throw new Error('Unable to get the browser test CSRF token.');
        }

        const clockPayload = await clockResponse.json() as { csrf_token?: unknown };
        if (typeof clockPayload.csrf_token !== 'string') {
            throw new Error('The browser test CSRF token is unavailable.');
        }

        const tokenResponse = await fetch('/_test/identity/verification-token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ email: applicantEmail, _csrf_token: clockPayload.csrf_token }),
        });
        if (!tokenResponse.ok) {
            throw new Error('Unable to issue the browser test verification link.');
        }

        const tokenPayload = await tokenResponse.json() as { token?: unknown };
        if (typeof tokenPayload.token !== 'string' || tokenPayload.token.length === 0) {
            throw new Error('The browser test verification link is unavailable.');
        }

        return tokenPayload.token;
    }, email);
}

test('transfers a verified standalone signup into its own organization-scoped directory', async ({ browser }) => {
    const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080';
    const appOrigin = new URL(baseUrl).origin;
    const bootstrapEmail = process.env.BROWSER_TEST_ADMIN_EMAIL;
    const bootstrapPassword = process.env.BROWSER_TEST_ADMIN_PASSWORD;
    const defaultMemberEmail = process.env.BROWSER_TEST_ROLE_ONLY_EMAIL;
    if (!bootstrapEmail || !bootstrapPassword || !defaultMemberEmail) {
        throw new Error('The isolated browser test accounts are not configured.');
    }

    const applicantEmail = `standalone-signup-${randomUUID()}@example.test`;
    const applicantPassword = `PortalSignup-${randomUUID()}!`;
    const familyName = `PortalFamily-${randomUUID().slice(0, 8)}`;
    const bootstrapDiagnostics: BrowserDiagnostics = {
        consoleErrors: [],
        externalRequests: [],
        failedRequests: [],
        httpErrors: [],
    };
    const applicantDiagnostics: BrowserDiagnostics = {
        consoleErrors: [],
        externalRequests: [],
        failedRequests: [],
        httpErrors: [],
    };
    const contexts: BrowserContext[] = [];

    try {
        const bootstrapContext = await browser.newContext({ baseURL: baseUrl });
        contexts.push(bootstrapContext);
        collectDiagnostics(bootstrapContext, bootstrapDiagnostics, appOrigin);
        const bootstrapPage = await bootstrapContext.newPage();
        await signIn(bootstrapPage, bootstrapEmail, bootstrapPassword);

        const applicantContext = await browser.newContext({ baseURL: baseUrl });
        contexts.push(applicantContext);
        collectDiagnostics(applicantContext, applicantDiagnostics, appOrigin);
        const applicantPage = await applicantContext.newPage();

        await applicantPage.goto('/register');
        await expect(applicantPage.getByRole('heading', { name: 'Create your account' })).toBeVisible();
        await applicantPage.getByRole('textbox', { name: 'First Name' }).fill('Portal');
        await applicantPage.getByRole('textbox', { name: 'Last Name' }).fill(familyName);
        await applicantPage.getByRole('textbox', { name: 'Email address' }).fill(applicantEmail);
        await applicantPage.getByRole('textbox', { name: 'Password' }).fill(applicantPassword);
        await applicantPage.getByRole('checkbox', { name: 'I agree to the Terms and Privacy Policy' }).check();
        await applicantPage.getByRole('button', { name: 'Create account' }).click();
        await expect(applicantPage).toHaveURL(/\/register$/);
        await expect(applicantPage.getByRole('status')).toContainText(
            'Registration request received. If an account can be registered, verification instructions will be sent.',
        );

        const bootstrapDirectoryResponse = await bootstrapPage.goto('/admin/accounts');
        expect(bootstrapDirectoryResponse?.status()).toBe(200);
        const bootstrapDirectory = bootstrapPage.getByRole('region', { name: 'Organization members' });
        const pendingApplicant = bootstrapDirectory.locator('article').filter({ hasText: applicantEmail });
        await expect(pendingApplicant).toHaveCount(0);

        const token = await issueVerificationToken(bootstrapPage, applicantEmail);
        try {
            await applicantPage.goto(`/verify-email/${token}`);
        } catch {
            throw new Error('The one-use verification link could not be opened.');
        }
        await expect(applicantPage.getByRole('heading', { name: 'Verify your email address' })).toBeVisible();
        await applicantPage.getByRole('form', { name: 'Verify your email address' })
            .getByRole('button', { name: 'Confirm' }).click();
        await expect.poll(() => new URL(applicantPage.url()).pathname === '/signin').toBe(true);
        await expect(applicantPage.getByRole('status').filter({
            hasText: 'If the verification link is valid, the account status has been updated.',
        })).toBeVisible();

        await bootstrapPage.goto('/admin/accounts');
        await expect(bootstrapPage.getByRole('region', { name: 'Organization members' })
            .locator('article').filter({ hasText: applicantEmail })).toHaveCount(0);

        await signIn(applicantPage, applicantEmail, applicantPassword);
        const applicantDirectoryResponse = await applicantPage.goto('/admin/accounts');
        expect(applicantDirectoryResponse?.status()).toBe(200);
        await expect(applicantPage.getByRole('heading', { name: 'Organization accounts' })).toBeVisible();
        await expect(applicantPage.getByText(familyName, { exact: true })).toBeVisible();

        const applicantDirectory = applicantPage.getByRole('region', { name: 'Organization members' });
        await expect(applicantDirectory.locator('article')).toHaveCount(1);
        const applicantCard = applicantDirectory.locator('article').filter({ hasText: applicantEmail });
        await expect(applicantCard).toContainText('Active');
        await expect(applicantCard).toContainText('(you)');
        await expect(applicantPage.getByText(bootstrapEmail, { exact: true })).toHaveCount(0);
        await expect(applicantPage.getByText(defaultMemberEmail, { exact: true })).toHaveCount(0);
        await expect(applicantPage.getByRole('button', { name: 'Send invitation' })).toBeVisible();
        await expect(applicantPage.getByRole('button', { name: 'Create account' })).toBeVisible();

        for (const observed of [bootstrapDiagnostics, applicantDiagnostics]) {
            expect(observed.consoleErrors).toEqual([]);
            expect(observed.externalRequests).toEqual([]);
            expect(observed.failedRequests).toEqual([]);
            expect(observed.httpErrors).toEqual([]);
        }
    } finally {
        await Promise.all(contexts.map((context) => context.close()));
    }
});