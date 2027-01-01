import { createHmac } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    cspWarnings: string[];
    externalRequests: string[];
    failedRequests: string[];
};

const diagnostics = new WeakMap<Page, BrowserDiagnostics>();
const frozenServerClockPages = new WeakSet<Page>();

type TestClockResponse = {
    csrf_token?: unknown;
    timestamp?: unknown;
};

test.beforeEach(({ page }) => {
    const observed: BrowserDiagnostics = {
        consoleErrors: [],
        cspWarnings: [],
        externalRequests: [],
        failedRequests: [],
    };
    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080').origin;

    page.on('request', (request) => {
        const url = new URL(request.url());
        if (url.origin !== appOrigin) {
            observed.externalRequests.push(request.url());
        }
    });
    page.on('response', (response) => {
        if (response.status() >= 400) {
            observed.failedRequests.push(`${response.status()} ${response.url()}`);
        }
    });
    page.on('requestfailed', (request) => {
        const failure = request.failure()?.errorText;
        const path = new URL(request.url()).pathname;
        const isAbortedReauthenticationFetch = failure === 'net::ERR_ABORTED'
            && request.resourceType() === 'fetch'
            && (path === '/account/reauthenticate/activity' || path === '/account/reauthenticate/status');
        if (!isAbortedReauthenticationFetch) {
            observed.failedRequests.push(`${failure ?? 'Unknown network failure'} ${request.url()}`);
        }
    });
    page.on('console', (message) => {
        if (message.type() !== 'error') {
            return;
        }

        const error = `${page.url()}: ${message.text()}`;
        if (message.text().includes('violates the following Content Security Policy directive')) {
            observed.cspWarnings.push(error);
        } else {
            observed.consoleErrors.push(error);
        }
    });
    page.on('pageerror', (error) => observed.consoleErrors.push(`${page.url()}: ${error.message}`));
    diagnostics.set(page, observed);
});

test.afterEach(async ({ page }) => {
    if (frozenServerClockPages.has(page)) {
        try {
            await setServerClock(page, 'resume');
        } catch {
            // Cleanup is best-effort if the clock service is unavailable.
        } finally {
            frozenServerClockPages.delete(page);
        }
    }

    const observed = diagnostics.get(page);
    expect(observed?.consoleErrors).toEqual([]);
    expect(observed?.externalRequests).toEqual([]);
    expect(observed?.failedRequests).toEqual([]);
    expect(observed?.cspWarnings).toEqual([]);
});

async function signIn(page: Page): Promise<void> {
    const email = process.env.BROWSER_TEST_ADMIN_EMAIL;
    const password = process.env.BROWSER_TEST_ADMIN_PASSWORD;
    if (!email || !password) {
        throw new Error('The isolated browser test account is not configured.');
    }

    await page.goto('/signin');
    await page.getByRole('textbox', { name: 'Email address' }).fill(email);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('textbox', { name: 'Password' }).fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/account\/profile$/);
}

async function completeSensitiveStepUp(page: Page): Promise<void> {
    const password = process.env.BROWSER_TEST_ADMIN_PASSWORD;
    if (!password) {
        throw new Error('The isolated browser test account is not configured.');
    }

    await expect(page.getByRole('heading', { name: 'Verify your identity' })).toBeVisible();
    const response = page.waitForResponse((candidate) =>
        new URL(candidate.url()).pathname === '/account/reauthenticate'
        && candidate.request().method() === 'POST'
        && candidate.status() === 303,
    );
    await page.getByLabel('Enter your password').fill(password);
    await page.getByRole('button', { name: 'Verify and continue' }).click();
    await response;
}

function currentTotpCode(secret: string, timestampMilliseconds: number): string {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const bits = [...secret.replace(/=+$/, '').toUpperCase()]
        .map((character) => alphabet.indexOf(character).toString(2).padStart(5, '0'))
        .join('');
    const key = Buffer.from(bits.match(/.{8}/g)?.map((byte) => Number.parseInt(byte, 2)) ?? []);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(timestampMilliseconds / 30_000)));
    const digest = createHmac('sha1', key).update(counter).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const code = ((digest[offset] & 0x7f) << 24)
        | ((digest[offset + 1] & 0xff) << 16)
        | ((digest[offset + 2] & 0xff) << 8)
        | (digest[offset + 3] & 0xff);

    return (code % 1_000_000).toString().padStart(6, '0');
}

async function setServerClock(page: Page, action: 'freeze' | 'resume'): Promise<number> {
    const timestamp = await page.evaluate(async (clockAction) => {
        const clockResponse = await fetch('/_test/clock', { credentials: 'same-origin', cache: 'no-store' });
        const clock = await clockResponse.json() as TestClockResponse;
        if (!clockResponse.ok || typeof clock.csrf_token !== 'string') {
            throw new Error('Unable to obtain the test clock CSRF token.');
        }

        const response = await fetch('/_test/clock', {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
            body: new URLSearchParams({ _csrf_token: clock.csrf_token, action: clockAction }),
        });
        const result = await response.json() as TestClockResponse;
        if (!response.ok || typeof result.timestamp !== 'string') {
            throw new Error('Unable to update the test clock.');
        }

        return result.timestamp;
    }, action);
    const timestampMilliseconds = Date.parse(timestamp);
    if (!Number.isFinite(timestampMilliseconds)) {
        throw new Error('The test clock returned an invalid timestamp.');
    }

    return timestampMilliseconds;
}

async function currentServerTimestampMilliseconds(page: Page): Promise<number> {
    const timestamp = await page.evaluate(async () => {
        const response = await fetch('/_test/clock', { credentials: 'same-origin', cache: 'no-store' });
        const clock = await response.json() as TestClockResponse;
        if (!response.ok || typeof clock.timestamp !== 'string') {
            throw new Error('Unable to read the test clock timestamp.');
        }

        return clock.timestamp;
    });
    const timestampMilliseconds = Date.parse(timestamp);
    if (!Number.isFinite(timestampMilliseconds)) {
        throw new Error('The test clock returned an invalid timestamp.');
    }

    return timestampMilliseconds;
}

test('renders enabled MFA as read-only after genuine TOTP enrollment', async ({ page }) => {
    await signIn(page);
    frozenServerClockPages.add(page);
    const frozenTimestampMilliseconds = await setServerClock(page, 'freeze');
    await page.goto('/account/mfa');
    if (new URL(page.url()).pathname === '/account/reauthenticate') {
        await completeSensitiveStepUp(page);
    }
    await expect(page).toHaveURL(/\/account\/mfa$/);
    await expect(page.getByRole('heading', { name: 'Set up multi-factor authentication' })).toBeVisible();

    const startForm = page.getByRole('form', { name: 'Set up multi-factor authentication' });
    await expect(startForm).toHaveAttribute('data-turbo', 'false');
    await expect(startForm.locator('input[name="_csrf_token"]')).toHaveValue(/.+/);
    const enrollmentResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/mfa/enroll' && response.request().method() === 'POST' && response.status() === 200,
    );
    await startForm.getByRole('button', { name: 'Start enrollment' }).click();
    await enrollmentResponse;

    const provisioningUri = await page.locator('#mfa-provisioning-uri code').textContent();
    if (!provisioningUri) {
        throw new Error('The MFA enrollment response did not include a provisioning URI.');
    }
    const secret = new URL(provisioningUri).searchParams.get('secret');
    if (!secret) {
        throw new Error('The MFA provisioning URI did not include a TOTP secret.');
    }

    const confirmForm = page.getByRole('form', { name: 'Confirm multi-factor authentication setup' });
    await expect(confirmForm).toHaveAttribute('data-turbo', 'false');
    await expect(confirmForm.locator('input[name="_csrf_token"]')).toHaveValue(/.+/);
    const codeInput = confirmForm.getByRole('textbox', { name: 'Six-digit authenticator code' });
    await expect(codeInput).toHaveAttribute('autocomplete', 'one-time-code');
    await expect(codeInput).toHaveAttribute('inputmode', 'numeric');
    const timestampMilliseconds = await currentServerTimestampMilliseconds(page);
    expect(timestampMilliseconds).toBe(frozenTimestampMilliseconds);
    await codeInput.fill(currentTotpCode(secret, timestampMilliseconds));
    const confirmResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/mfa/confirm' && response.request().method() === 'POST' && response.status() === 200,
    );
    await confirmForm.getByRole('button', { name: 'Confirm and enable' }).click();
    await confirmResponse;
    await expect(page.getByRole('heading', { name: 'Save your recovery codes' })).toBeVisible();

    const enabledResponse = await page.goto('/account/mfa');
    expect(enabledResponse?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Multi-factor authentication', exact: true })).toBeVisible();
    await expect(page.getByRole('status')).toContainText('Multi-factor authentication is enabled');
    await expect(page.getByRole('navigation', { name: 'Account sections' }).getByRole('link', { name: 'Multi-factor authentication' }))
        .toHaveAttribute('aria-current', 'page');
    await expect(page.locator('form[action="/account/mfa/enroll"]')).toHaveCount(0);
    await expect(page.locator('form[action="/account/mfa/confirm"]')).toHaveCount(0);
    await expect(page.locator('#mfa-provisioning-uri, #mfa-manual-secret')).toHaveCount(0);
    const enabledPageHtml = await page.content();
    expect(enabledPageHtml).not.toContain(provisioningUri);
    expect(enabledPageHtml).not.toContain(secret);
    expect(enabledPageHtml).not.toMatch(/otpauth:\/\//i);
});