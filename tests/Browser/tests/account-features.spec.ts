import { createHash, randomUUID } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    externalRequests: string[];
    failedRequests: string[];
    httpErrors: string[];
};

const diagnostics = new WeakMap<Page, BrowserDiagnostics>();

function observeBrowser(page: Page): BrowserDiagnostics {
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

async function sessionCookieDigest(page: Page): Promise<string> {
    const cookie = (await page.context().cookies()).find(({ name }) => name.toLowerCase().includes('sess'));
    if (!cookie) {
        throw new Error('The authenticated browser session cookie is unavailable.');
    }

    return createHash('sha256').update(cookie.value).digest('hex');
}

async function signIn(page: Page, email: string, password: string): Promise<void> {
    await page.goto('/signin');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await page.getByRole('textbox', { name: 'Email address' }).fill(email);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('textbox', { name: 'Password' }).fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/account$/);
}

test.beforeEach(({ page }) => diagnostics.set(page, observeBrowser(page)));

test.afterEach(({ page }) => {
    const observed = diagnostics.get(page);
    expect(observed).toBeDefined();
    assertBrowserDiagnostics(observed!);
});

test('keeps profile, pending contact, preferences, privacy, and application states usable', async ({ page }) => {
    const email = requiredCredential('BROWSER_TEST_ROLE_ONLY_EMAIL');
    const password = requiredCredential('BROWSER_TEST_ROLE_ONLY_PASSWORD');
    await signIn(page, email, password);

    const profileResponse = await page.goto('/account/profile');
    expect(profileResponse?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
    const profileDetails = page.getByRole('region', { name: 'Profile details' });
    await expect(profileDetails.getByText(email, { exact: true })).toBeVisible();
    const contactDetails = page.getByRole('region', { name: 'Contact details' });
    await expect(contactDetails.getByLabel('New email address')).toBeVisible();

    const photoForm = page.locator('form[action="/account/profile/photo"]');
    if (await photoForm.count() > 0) {
        const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGNgYAAAAAMAASsJTYQAAAAASUVORK5CYII=';
        const browserCanDecodePng = await page.evaluate(async (data) => {
            const image = new Image();
            image.src = `data:image/png;base64,${data}`;
            try {
                await image.decode();
                return image.naturalWidth === 1 && image.naturalHeight === 1;
            } catch {
                return false;
            }
        }, png);

        if (browserCanDecodePng) {
            await photoForm.locator('input[name="photo"]').setInputFiles({
                name: `browser-profile-${randomUUID()}.png`,
                mimeType: 'image/png',
                buffer: Buffer.from(png, 'base64'),
            });
            await photoForm.getByRole('button', { name: 'Save profile photo' }).click();
            await expect(page.locator('[data-flash="success"]')).toContainText('Your profile photo has been updated.');
            const photo = page.getByRole('img', { name: 'Your profile photo' });
            await expect(photo).toBeVisible();
            await expect.poll(() => photo.evaluate((image) => (image as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
        }
    } else {
        await expect(page.getByText('Photo processing is unavailable on this server.')).toBeVisible();
    }

    const pendingEmail = `browser-pending-${randomUUID()}@example.test`;
    const emailForm = page.locator('form[action="/account/profile/email"]');
    await emailForm.getByLabel('New email address').fill(pendingEmail);
    await emailForm.getByLabel('Current password').fill(password);
    await emailForm.getByRole('button', { name: 'Send verification link' }).click();
    await expect(page.locator('[data-flash="status"]')).toContainText('Your current email remains active until verification.');
    await page.reload();
    await expect(profileDetails.getByText(email, { exact: true })).toBeVisible();
    await expect(contactDetails.getByText(`Pending email: ${pendingEmail}`, { exact: false })).toBeVisible();
    await expect(page.getByText(pendingEmail, { exact: true })).toHaveCount(1);
    await expect(page.getByText(/\/account\/profile\/email\/verify\//)).toHaveCount(0);
    await page.getByRole('button', { name: 'Open account menu' }).click();
    const accountMenu = page.getByRole('dialog', { name: 'Account menu' });
    await expect(accountMenu.getByText(email, { exact: true })).toBeVisible();
    await expect(accountMenu.getByText(pendingEmail, { exact: true })).toHaveCount(0);
    await accountMenu.getByRole('button', { name: 'Close' }).click();

    await page.goto('/account/settings');
    await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();
    const emailPreference = page.getByRole('switch', { name: 'Show email in account menu' });
    const photoPreference = page.getByRole('switch', { name: 'Show profile photo in account menu' });
    await expect(emailPreference).toHaveAccessibleName('Show email in account menu');
    await expect(photoPreference).toHaveAccessibleName('Show profile photo in account menu');
    const initialEmailPreference = await emailPreference.isChecked();
    const initialPhotoPreference = await photoPreference.isChecked();

    await emailPreference.setChecked(true);
    await photoPreference.setChecked(false);
    await expect(emailPreference).toBeChecked();
    await expect(photoPreference).not.toBeChecked();
    const preferenceRequest = page.waitForRequest(request =>
        request.method() === 'POST' && new URL(request.url()).pathname === '/account/settings',
    );
    const preferenceResponse = page.waitForResponse(response =>
        response.request().method() === 'POST' && new URL(response.url()).pathname === '/account/settings',
    );
    await page.getByRole('button', { name: 'Save preferences' }).click();
    const submittedPreferences = new URLSearchParams((await preferenceRequest).postData() ?? '');
    expect(submittedPreferences.get('show_email_in_menu')).toBe('1');
    expect(submittedPreferences.get('show_profile_photo')).toBeNull();
    expect((await preferenceResponse).status()).toBe(303);
    await expect(page.locator('[data-flash="status"]')).toContainText('Your account preferences have been saved.');
    await expect(page.getByRole('status').filter({ hasText: 'Your account preferences have been saved.' })).toBeVisible();
    await page.reload();
    await expect(emailPreference).toBeChecked();
    await expect(photoPreference).not.toBeChecked();
    await emailPreference.setChecked(initialEmailPreference);
    await photoPreference.setChecked(initialPhotoPreference);
    const restoredPreferences = page.waitForResponse(response =>
        response.request().method() === 'POST' && new URL(response.url()).pathname === '/account/settings',
    );
    await page.getByRole('button', { name: 'Save preferences' }).click();
    expect((await restoredPreferences).status()).toBe(303);
    await page.reload();
    await expect(emailPreference).toBeChecked({ checked: initialEmailPreference });
    await expect(photoPreference).toBeChecked({ checked: initialPhotoPreference });

    await page.goto('/account/privacy');
    await expect(page.getByRole('heading', { name: 'Privacy', exact: true })).toBeVisible();
    const recordedConsent = page.getByRole('region', { name: 'Recorded consent' });
    await expect(recordedConsent.locator('[data-slot="empty"]')).toBeVisible();
    await expect(recordedConsent).toContainText('No legal consent record is available for this account.');
    await expect(page.getByRole('heading', { name: 'Approximate network information' })).toBeVisible();
    await expect(page.getByText(/When country rules are active or session history records a sign-in/)).toBeVisible();

    await page.goto('/account/applications');
    await expect(page.getByRole('heading', { name: 'Connected applications', exact: true })).toBeVisible();
    const applications = page.getByRole('region', { name: 'No connected applications' });
    await expect(applications.getByRole('heading', { name: 'No connected applications' })).toBeVisible();
    await expect(applications.locator('[data-slot="empty"]')).toBeVisible();
    await expect(applications).toContainText('Applications you approve through the OIDC consent screen will appear here.');
});

test('saves non-locking security rules and protects session, activity, and one-time app-password details', async ({ page }) => {
    const email = requiredCredential('BROWSER_TEST_ROLE_ONLY_EMAIL');
    const password = requiredCredential('BROWSER_TEST_ROLE_ONLY_PASSWORD');
    await signIn(page, email, password);
    await page.goto('/account/security');
    await expect(page.getByRole('heading', { name: 'Security', exact: true })).toBeVisible();
    const ipRules = page.getByRole('region', { name: 'IP address rules' });
    const countryRules = page.getByRole('region', { name: 'Country rules' });
    await expect(ipRules.locator('[data-slot="empty"]')).toContainText('No IP address rules are set.');
    await expect(countryRules.locator('[data-slot="empty"]')).toContainText('No country rules are set.');
    await expect(page.getByText('No app passwords have been created.')).toBeVisible();
    await expect(page.getByText('No passkeys are registered.')).toBeVisible();

    const octet = Math.max(1, Number.parseInt(randomUUID().slice(0, 2), 16) % 254);
    const testAddress = `203.0.113.${octet}`;
    const ipRuleForm = page.locator('form[action="/account/security/rules"]').filter({ has: page.locator('#ip-rule-value') });
    await expect(ipRuleForm.getByRole('radiogroup', { name: 'Rule effect' })).toBeVisible();
    await expect(ipRuleForm.getByRole('radio', { name: 'Deny this network' })).toBeChecked();
    await ipRuleForm.getByLabel('IP address or CIDR network').fill(testAddress);
    await ipRuleForm.getByLabel('Deny this network').check();
    await ipRuleForm.getByLabel('Current password').fill(password);
    await ipRuleForm.getByRole('button', { name: 'Add IP rule' }).click();
    await expect(page.locator('[data-flash="status"]')).toContainText('The security rule has been saved.');
    const ipRule = page.locator('li').filter({ hasText: testAddress });
    await expect(ipRule).toContainText('Deny');
    const removeIpForm = ipRule.locator('form');
    await removeIpForm.getByLabel('Current password').fill(password);
    await removeIpForm.getByRole('button', { name: 'Remove rule' }).click();
    await expect(page.getByText('No IP address rules are set.')).toBeVisible();

    const countryRuleForm = page.locator('form[action="/account/security/rules"]').filter({ has: page.locator('#country-rule-value') });
    await countryRuleForm.getByLabel('Country code').fill('DE');
    await countryRuleForm.getByLabel('Deny this country').check();
    await countryRuleForm.getByLabel('Current password').fill(password);
    await countryRuleForm.getByRole('button', { name: 'Add country rule' }).click();
    await expect(page.locator('[data-flash="status"]')).toContainText('The security rule has been saved.');
    const countryRule = countryRules.locator('li').filter({ hasText: 'DE' });
    await expect(countryRule).toContainText('Deny');
    const removeCountryForm = countryRule.locator('form');
    await removeCountryForm.getByLabel('Current password').fill(password);
    await removeCountryForm.getByRole('button', { name: 'Remove rule' }).click();
    await expect(page.getByText('No country rules are set.')).toBeVisible();
    await expect(page.getByRole('radio', { name: 'Disabled' })).toBeChecked();
});

test('issues one-time app passwords and shows minimized sessions and safe activity', async ({ page }) => {
    const email = requiredCredential('BROWSER_TEST_ROLE_ONLY_EMAIL');
    const password = requiredCredential('BROWSER_TEST_ROLE_ONLY_PASSWORD');
    await signIn(page, email, password);
    await page.goto('/account/security');
    const appPasswordLabel = `browser-${randomUUID()}`;
    const appPasswords = page.getByRole('region', { name: 'App passwords' });
    await expect(appPasswords).toContainText('limited to HTTPS GET /api/identity/me');
    const createAppPasswordForm = page.locator('form[action="/account/security/app-passwords"]');
    await createAppPasswordForm.getByLabel('App-password name').fill(appPasswordLabel);
    await createAppPasswordForm.getByLabel('Current password').fill(password);
    await createAppPasswordForm.getByRole('button', { name: 'Create app password' }).click();
    await expect(appPasswords.getByRole('status')).toContainText('It will not be shown again.');
    const oneTimeValue = await appPasswords.locator('code').textContent();
    expect(oneTimeValue?.trim().length).toBeGreaterThan(10);
    await expect(appPasswords.locator('li').filter({ hasText: appPasswordLabel })).toBeVisible();

    await page.reload();
    await expect(appPasswords.getByRole('status').locator('code')).toHaveCount(0);
    await expect(appPasswords).not.toContainText(oneTimeValue!.trim());
    const appPasswordEntry = appPasswords.locator('li').filter({ hasText: appPasswordLabel });
    const revokeAppPasswordForm = appPasswordEntry.locator('form');
    await revokeAppPasswordForm.getByLabel('Current password').fill(password);
    await revokeAppPasswordForm.getByRole('button', { name: 'Revoke' }).click();
    await expect(page.locator('[data-flash="status"]')).toContainText('The app password has been revoked.');
    await expect(appPasswordEntry).toContainText('Revoked');
    await expect(appPasswordEntry.locator('[data-slot="badge"]')).toHaveText('Revoked');

    await page.goto('/account/sessions');
    await expect(page.getByRole('heading', { name: 'Active browser sessions' })).toBeVisible();
    const currentSession = page.getByRole('listitem').filter({ hasText: 'This device' });
    await expect(currentSession).toHaveCount(1);
    await expect(currentSession).toHaveAttribute('data-slot', 'item');
    await expect(currentSession.locator('[data-slot="badge"]')).toHaveText('This device');
    await expect(currentSession).toContainText('Unknown country');
    await expect(page.getByText(/(?:10\.\d{1,3}\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|203\.0\.113\.)/)).toHaveCount(0);

    await page.goto('/account/activity');
    await expect(page.getByRole('heading', { name: 'Recent activity' })).toBeVisible();
    const activity = page.getByRole('region', { name: 'Recent activity' });
    const appPasswordCreated = activity.getByRole('listitem').filter({ hasText: 'App password created' });
    const appPasswordRevoked = activity.getByRole('listitem').filter({ hasText: 'App password revoked' });
    await expect(appPasswordCreated).toBeVisible();
    await expect(appPasswordCreated.locator('time')).toHaveAttribute('datetime', /\d{4}-\d{2}-\d{2}T/);
    await expect(appPasswordRevoked).toBeVisible();
    await expect(page.getByText(/203\.0\.113\./)).toHaveCount(0);
});

test('confirms retention after password-step-up session migration', async ({ page }) => {

    const ownerEmail = requiredCredential('BROWSER_TEST_OUTSIDE_OWNER_EMAIL');
    const ownerPassword = requiredCredential('BROWSER_TEST_OUTSIDE_OWNER_PASSWORD');
    await signIn(page, ownerEmail, ownerPassword);

    await page.goto('/admin/accounts/retention');
    await expect(page.getByRole('heading', { name: 'Audit retention', exact: true })).toBeVisible();
    const sessionBeforePreview = await sessionCookieDigest(page);
    const retentionPreview = page.locator('form[action="/admin/accounts/retention/preview"]');
    await retentionPreview.getByLabel('Retention period in days').fill('3650');
    await retentionPreview.getByLabel('Your current password').fill(ownerPassword);
    await retentionPreview.getByRole('button', { name: 'Preview expiry' }).click();
    const review = page.getByRole('region', { name: 'Review and confirm' });
    await expect(review).toBeVisible();
    expect(await sessionCookieDigest(page)).not.toBe(sessionBeforePreview);
    await expect(review).toContainText('to 3650 days');
    await expect(review).toContainText('would expire 0 audit events');
    const confirmationForm = page.locator('form[action="/admin/accounts/retention/confirm"]');
    await confirmationForm.getByLabel('Type DELETE EXPIRED AUDIT EVENTS to confirm').fill('DELETE EXPIRED AUDIT EVENTS');
    await confirmationForm.getByLabel('Your current password').fill(ownerPassword);
    const confirmationCsrfToken = await confirmationForm.locator('input[name="_csrf_token"]').inputValue();
    const sessionBeforeConfirmation = await sessionCookieDigest(page);
    const cookiesBeforeConfirmation = await page.context().cookies();
    const confirmationPost = page.waitForResponse(response =>
        response.request().method() === 'POST' && new URL(response.url()).pathname === '/admin/accounts/retention/confirm',
    );
    const confirmationGet = page.waitForResponse(response =>
        response.request().method() === 'GET' && new URL(response.url()).pathname === '/admin/accounts/retention',
    );
    await confirmationForm.getByRole('button', { name: 'Save policy and delete expired events' }).click();
    const confirmationResponse = await confirmationPost;
    const confirmationPayload = new URLSearchParams(confirmationResponse.request().postData() ?? '');
    const confirmationHeaders = await confirmationResponse.request().allHeaders();
    const confirmationCookie = confirmationHeaders.cookie ?? '';
    expect(cookiesBeforeConfirmation.some(cookie =>
        confirmationCookie.includes(`${cookie.name}=${cookie.value}`),
    )).toBe(true);
    expect(confirmationPayload.get('_csrf_token')).toBe(confirmationCsrfToken);
    expect(confirmationResponse.status()).toBe(303);
    expect((await confirmationGet).status()).toBe(200);
    expect(await sessionCookieDigest(page)).toBe(sessionBeforeConfirmation);
    await expect(page.getByRole('region', { name: 'Current policy' })).toContainText('3650 days');
});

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

    const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? 'http://app:8080';
    const memberContext = await browser.newContext({ baseURL: baseUrl });
    try {
        const memberPage = await memberContext.newPage();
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
        const memberConfirmationResponse = memberPage.waitForResponse(response =>
            response.request().method() === 'POST' && new URL(response.url()).pathname.includes('/confirm'),
        );
        await memberConfirmationForm.getByRole('button', { name: 'Confirm ownership transfer' }).click();
        expect((await memberConfirmationResponse).status()).toBe(303);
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
        await memberContext.close();
    }
});