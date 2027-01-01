import { expect, test, type Page, type Response } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    cspWarnings: string[];
    externalRequests: string[];
    failedRequests: string[];
};

type IdleStatus = {
    state: string;
    reauthentication_required: boolean;
    challenge_available: boolean;
    idle_timeout_seconds: number;
    remaining_seconds: number;
};

const diagnostics = new WeakMap<Page, BrowserDiagnostics>();
const frozenServerClockPages = new WeakSet<Page>();

type TestClockAction = { action: 'freeze' | 'resume' } | { action: 'advance'; seconds: number };

function isStatusResponse(response: Response): boolean {
    const url = new URL(response.url());
    return url.pathname === '/account/reauthenticate/status' && response.request().method() === 'GET';
}

test.beforeEach(async ({ page }) => {
    const observed: BrowserDiagnostics = {
        consoleErrors: [],
        cspWarnings: [],
        externalRequests: [],
        failedRequests: [],
    };
    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080').origin;

    await page.clock.install();
    page.on('request', (request) => {
        if (new URL(request.url()).origin !== appOrigin) {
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
        if (failure !== 'net::ERR_ABORTED') {
            observed.failedRequests.push(`${failure ?? 'Unknown network failure'} ${request.url()}`);
        }
    });
    page.on('console', (message) => {
        if (message.type() !== 'error') {
            return;
        }

        const error = `${page.url()}: ${message.text()} ${JSON.stringify(message.location())}`;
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
            await setServerClock(page, { action: 'resume' });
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
    const statusResponse = page.waitForResponse(isStatusResponse);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/account\/profile$/);
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
    await statusResponse;
}

async function openProtectedPage(page: Page, path: string): Promise<void> {
    const statusResponse = page.waitForResponse(isStatusResponse);
    const response = await page.goto(path);
    expect(response?.status()).toBe(200);
    await expect(page).toHaveURL(new RegExp(`${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await statusResponse;
}

async function setServerClock(page: Page, clockAction: TestClockAction): Promise<void> {
    const status = await page.evaluate(async (action) => {
        const tokenResponse = await fetch('/_test/clock', { credentials: 'same-origin', cache: 'no-store' });
        const tokenData = await tokenResponse.json();
        if (!tokenResponse.ok || typeof tokenData.csrf_token !== 'string') {
            throw new Error('Unable to obtain the test clock CSRF token.');
        }

        const body = new URLSearchParams({ _csrf_token: tokenData.csrf_token, action: action.action });
        if (action.action === 'advance') {
            body.set('seconds', String(action.seconds));
        }

        const response = await fetch('/_test/clock', {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
            body,
        });

        return response.status;
    }, clockAction);

    expect(status).toBe(200);
    if (clockAction.action === 'freeze') {
        frozenServerClockPages.add(page);
    }
}

async function advanceServerClock(page: Page, seconds: number): Promise<void> {
    await setServerClock(page, { action: 'advance', seconds });
}

async function readStatus(page: Page): Promise<IdleStatus> {
    const result = await page.evaluate(async () => {
        const response = await fetch('/account/reauthenticate/status', {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/json' },
        });
        return { status: response.status, body: await response.json() };
    });

    expect(result.status).toBe(200);
    return result.body as IdleStatus;
}

async function fetchProtectedGet(page: Page, path: string): Promise<number> {
    return page.evaluate(async (url) => {
        const response = await fetch(url, {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/json' },
        });
        return response.status;
    }, path);
}

async function submitChallengePassword(page: Page): Promise<void> {
    const password = process.env.BROWSER_TEST_ADMIN_PASSWORD;
    if (!password) {
        throw new Error('The isolated browser test account is not configured.');
    }

    await expect(page.getByRole('heading', { name: 'Verify your identity', exact: true })).toBeVisible();
    await expect(page.locator('body')).not.toHaveAttribute('data-controller', 'account-idle-reauth');
    const passwordField = page.getByLabel('Enter your password');
    await expect(passwordField).toHaveAttribute('autocomplete', 'current-password');
    await expect(passwordField).toHaveAttribute('maxlength', '1024');
    await expect(passwordField).toHaveValue('');
    const formResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/reauthenticate'
        && response.request().method() === 'POST'
        && response.status() === 303,
    );
    await page.getByLabel('Enter your password').fill(password);
    await page.getByRole('button', { name: 'Verify and continue' }).click();
    await formResponse;
}

test('enforces account and admin idle boundaries, activity refresh, and tab resume safely', async ({ page }) => {
    const protectedRequests: string[] = [];
    page.on('request', (request) => {
        const url = new URL(request.url());
        if (url.pathname === '/account' || url.pathname.startsWith('/account/')) {
            protectedRequests.push(`${request.method()} ${url.pathname}${url.search}`);
        }
    });

    await signIn(page);
    await setServerClock(page, { action: 'freeze' });
    await openProtectedPage(page, '/account/profile');

    const baselineActivityResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/reauthenticate/activity'
        && response.request().method() === 'POST',
    );
    await page.evaluate(() => window.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true })));
    expect((await baselineActivityResponse).status()).toBe(204);
    expect((await readStatus(page)).remaining_seconds).toBe(600);

    await advanceServerClock(page, 599);
    await page.clock.fastForward(599_000);

    const remaining = await readStatus(page);
    expect(remaining).toMatchObject({
        state: 'fresh',
        reauthentication_required: false,
        idle_timeout_seconds: 600,
        remaining_seconds: 1,
    });
    expect(await fetchProtectedGet(page, '/account/profile')).toBe(200);
    expect((await readStatus(page)).remaining_seconds).toBe(1);

    await advanceServerClock(page, 1);
    await page.clock.fastForward(1_000);
    await expect(page.getByRole('heading', { name: 'Verify your identity', exact: true })).toBeVisible();
    await expect(page.locator('#account-sidebar')).toHaveCount(0);
    await expect(page.getByRole('form', { name: 'Verify your identity' })).toHaveAttribute('data-turbo', 'false');

    const requestCountBeforeStepUp = protectedRequests.length;
    await submitChallengePassword(page);
    await expect(page).toHaveURL(/\/account\/profile$/);
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
    const postStepUpRequests = protectedRequests.slice(requestCountBeforeStepUp);
    expect(postStepUpRequests).toContain('GET /account/profile');
    expect(postStepUpRequests.some((request) => request.startsWith('POST ') && request !== 'POST /account/reauthenticate')).toBe(false);

    await openProtectedPage(page, '/admin/accounts');
    const memberCards = page.getByRole('region', { name: 'Organization members' }).locator('article:visible');
    await expect(memberCards).toHaveCount(2);
    const visibleMembers = await memberCards.allTextContents();
    const blockedInviteEmail = 'blocked-invite@example.test';

    await advanceServerClock(page, 599);
    await page.clock.fastForward(599_000);
    const adminRemaining = await readStatus(page);
    expect(adminRemaining.remaining_seconds).toBe(1);
    expect(await fetchProtectedGet(page, '/admin/accounts')).toBe(200);
    expect((await readStatus(page)).remaining_seconds).toBe(1);

    await advanceServerClock(page, 1);
    const expiredPost = await page.request.post('/admin/accounts/invite', {
        form: { 'invite[email]': blockedInviteEmail },
        maxRedirects: 0,
    });
    expect(expiredPost.status()).toBe(303);
    expect(expiredPost.headers().location).toBe('/account/reauthenticate');

    await expect(page).toHaveURL(/\/account\/reauthenticate$/);
    await expect(page.getByRole('heading', { name: 'Verify your identity', exact: true })).toBeVisible();
    await submitChallengePassword(page);
    await openProtectedPage(page, '/admin/accounts');
    expect(await memberCards.allTextContents()).toEqual(visibleMembers);
    await expect(page.getByText(blockedInviteEmail, { exact: true })).toHaveCount(0);

    await openProtectedPage(page, '/account/profile');

    await advanceServerClock(page, 300);
    expect((await readStatus(page)).remaining_seconds).toBe(300);

    const activityRequests: string[] = [];
    page.on('request', (request) => {
        if (new URL(request.url()).pathname === '/account/reauthenticate/activity' && request.method() === 'POST') {
            activityRequests.push(request.url());
        }
    });
    const activityResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/reauthenticate/activity'
        && response.request().method() === 'POST',
    );
    await page.evaluate(() => {
        for (let index = 0; index < 10; index++) {
            window.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true }));
            window.dispatchEvent(new Event('input', { bubbles: true }));
        }
    });
    expect((await activityResponse).status()).toBe(204);
    expect(activityRequests).toHaveLength(1);
    await page.clock.fastForward(1_000);
    expect(activityRequests).toHaveLength(1);
    expect((await readStatus(page)).remaining_seconds).toBe(600);

    await page.clock.fastForward(13_000);
    await page.evaluate(() => {
        window.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true }));
        window.dispatchEvent(new Event('input', { bubbles: true }));
    });
    expect(activityRequests).toHaveLength(1);
    await page.clock.fastForward(1_000);
    const nextActivityResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/reauthenticate/activity'
        && response.request().method() === 'POST',
    );
    await page.evaluate(() => window.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true })));
    expect((await nextActivityResponse).status()).toBe(204);
    expect(activityRequests).toHaveLength(2);
    expect((await readStatus(page)).remaining_seconds).toBe(600);

    await advanceServerClock(page, 300);
    await page.evaluate(() => {
        Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
        document.dispatchEvent(new Event('visibilitychange'));
        for (let index = 0; index < 5; index++) {
            window.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true }));
            window.dispatchEvent(new Event('input', { bubbles: true }));
        }
    });
    expect((await readStatus(page)).remaining_seconds).toBe(300);
    expect(activityRequests).toHaveLength(2);
    const resumeStatus = page.waitForResponse(isStatusResponse);
    await page.evaluate(() => {
        Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
        document.dispatchEvent(new Event('visibilitychange'));
    });
    await resumeStatus;
    await advanceServerClock(page, 300);
    const expiredStatus = page.waitForResponse((response) => isStatusResponse(response) && response.status() === 200);
    await page.evaluate(() => {
        document.dispatchEvent(new Event('visibilitychange'));
    });
    await expiredStatus;

    await expect(page.getByRole('heading', { name: 'Verify your identity', exact: true })).toBeVisible();
});

test('retries one transient status failure without reloading the protected page', async ({ page }) => {
    await signIn(page);

    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080').origin;
    let failedOnce = false;
    await page.route((url) => url.origin === appOrigin && url.pathname === '/account/reauthenticate/status', async (route) => {
        if (!failedOnce) {
            failedOnce = true;
            await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
            return;
        }

        await route.continue();
    });

    const protectedNavigations: string[] = [];
    page.on('request', (request) => {
        const url = new URL(request.url());
        if (request.isNavigationRequest() && request.method() === 'GET' && url.pathname === '/account/profile') {
            protectedNavigations.push(request.url());
        }
    });
    const recoveredStatus = page.waitForResponse((response) => isStatusResponse(response) && response.status() === 200);
    await openProtectedPage(page, '/account/profile');
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
    await page.clock.fastForward(5_000);
    await recoveredStatus;

    expect(failedOnce).toBe(true);
    expect(protectedNavigations).toHaveLength(1);
    await expect(page).toHaveURL(/\/account\/profile$/);
});