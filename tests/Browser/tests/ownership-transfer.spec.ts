import { expect, test, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    externalRequests: string[];
    failedRequests: string[];
    httpErrors: string[];
};

function observeBrowser(page: Page): BrowserDiagnostics {
    const observed: BrowserDiagnostics = {
        consoleErrors: [],
        externalRequests: [],
        failedRequests: [],
        httpErrors: [],
    };
    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080').origin;

    page.on('request', (request) => {
        if (new URL(request.url()).origin !== appOrigin) {
            observed.externalRequests.push(request.url());
        }
    });
    page.on('response', (response) => {
        if (response.status() >= 400) {
            observed.httpErrors.push(`${response.status()} ${response.request().method()} ${new URL(response.url()).pathname}`);
        }
    });
    page.on('requestfailed', (request) => {
        const failure = request.failure()?.errorText;
        if (failure !== 'net::ERR_ABORTED') {
            observed.failedRequests.push(`${failure ?? 'Unknown network failure'} ${request.url()}`);
        }
    });
    page.on('console', (message) => {
        if (message.type() === 'error') {
            observed.consoleErrors.push(`${page.url()}: ${message.text()}`);
        }
    });
    page.on('pageerror', (error) => observed.consoleErrors.push(`${page.url()}: ${error.message}`));

    return observed;
}

function assertBrowserDiagnostics(observed: BrowserDiagnostics): void {
    expect(observed.consoleErrors).toEqual([]);
    expect(observed.externalRequests).toEqual([]);
    expect(observed.failedRequests).toEqual([]);
    expect(observed.httpErrors).toEqual([]);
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
    await expect(page).toHaveURL(/\/account\/profile$/);
}

test('completes ownership transfer in the separate disposable organization', async ({ page, browser }) => {
    const ownerEmail = requiredCredential('BROWSER_TEST_OUTSIDE_OWNER_EMAIL');
    const ownerPassword = requiredCredential('BROWSER_TEST_OUTSIDE_OWNER_PASSWORD');
    const memberEmail = requiredCredential('BROWSER_TEST_OUTSIDE_MEMBER_EMAIL');
    const memberPassword = requiredCredential('BROWSER_TEST_OUTSIDE_MEMBER_PASSWORD');
    await signIn(page, ownerEmail, ownerPassword);

    const directoryResponse = await page.goto('/admin/accounts');
    expect(directoryResponse?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Organization accounts', exact: true })).toBeVisible();
    await expect(page.getByText(ownerEmail, { exact: true })).toBeVisible();
    await expect(page.getByText(memberEmail, { exact: true })).toBeVisible();

    const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? 'http://identity.test:8080';
    const memberContext = await browser.newContext({ baseURL: baseUrl });
    let memberPage: Page | undefined;
    try {
        memberPage = await memberContext.newPage();
        const memberDiagnostics = observeBrowser(memberPage);
        await signIn(memberPage, memberEmail, memberPassword);
        const memberDirectoryResponse = await memberPage.goto('/admin/accounts');
        expect(memberDirectoryResponse?.status()).toBe(200);
        await expect(memberPage.getByRole('heading', { name: 'Your organization contact' })).toBeVisible();
        await expect(memberPage.getByRole('link', { name: ownerEmail })).toHaveAttribute('href', `mailto:${ownerEmail}`);
        await expect(memberPage.getByText('Read-only directory')).toBeVisible();

        await page.goto('/account/organization/transfers');
        await expect(page.getByRole('heading', { name: 'Ownership transfer', exact: true })).toBeVisible();
        await expect(page.getByRole('heading', { name: 'Request a transfer' })).toBeVisible();
        const requestForm = page.locator('form[action="/account/organization/transfers/request"]');
        await requestForm.getByLabel('Active organization member').selectOption({ label: `Browser Outside Member — ${memberEmail}` });
        await requestForm.getByLabel('Your current password').fill(ownerPassword);
        await requestForm.getByRole('button', { name: 'Send transfer request' }).click();
        const pendingTransfer = page.locator('article').filter({ hasText: memberEmail });
        await expect(pendingTransfer).toContainText('Waiting for the selected member to confirm.');

        await memberPage.goto('/account/organization/transfers');
        await expect(memberPage.getByRole('heading', { name: 'Requests sent to you' })).toBeVisible();
        const incomingTransfer = memberPage.locator('article').filter({ hasText: 'Transfer request from your organization owner' });
        await expect(incomingTransfer).toBeVisible();
        const memberConfirmationForm = incomingTransfer.locator('form');
        await memberConfirmationForm.getByLabel('Your current password').fill(memberPassword);
        const memberConfirmationPage = memberPage.waitForResponse(response =>
            response.request().method() === 'GET' && new URL(response.url()).pathname === '/account/organization/transfers',
        );
        const memberConfirmationResponse = memberPage.waitForResponse(response =>
            response.request().method() === 'POST' && new URL(response.url()).pathname.includes('/confirm'),
        );
        await memberConfirmationForm.getByRole('button', { name: 'Confirm ownership transfer' }).click();
        expect((await memberConfirmationResponse).status()).toBe(303);
        expect((await memberConfirmationPage).status()).toBe(200);
        await expect(memberPage.locator('[data-flash="status"]')).toContainText('Your confirmation is recorded.');

        await page.reload();
        const confirmedTransfer = page.locator('article').filter({ hasText: memberEmail });
        await expect(confirmedTransfer).toContainText('The member confirmed. Complete the transfer within five minutes of their confirmation.');
        const completionForm = confirmedTransfer.locator('form[action*="/complete"]');
        await completionForm.getByLabel('Your current password').fill(ownerPassword);
        await completionForm.getByRole('button', { name: 'Complete ownership transfer' }).click();
        await expect(page.getByRole('heading', { name: 'Requests sent to you' })).toBeVisible();

        await memberPage.reload();
        await expect(memberPage.getByRole('heading', { name: 'Request a transfer' })).toBeVisible();
        await expect(memberPage.getByRole('heading', { name: 'Pending transfers' })).toBeVisible();
        assertBrowserDiagnostics(memberDiagnostics);
    } finally {
        if (memberPage && !memberPage.isClosed()) {
            await memberPage.close({ runBeforeUnload: false });
        }
        await memberContext.close();
    }
});