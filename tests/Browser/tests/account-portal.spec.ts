import { expect, test, type Page } from '@playwright/test';

type BrowserDiagnostics = {
    consoleErrors: string[];
    cspWarnings: string[];
    externalRequests: string[];
    failedRequests: string[];
};

type SectionNavigationTestWindow = Window & {
    sectionNavigationObserverRoots?: string[];
};

const diagnostics = new WeakMap<Page, BrowserDiagnostics>();
const helpDocuments = [
    ['User Guide', 'ACCOUNT_PORTAL_HELP_USER_GUIDE_URL'],
    ['Developer Guide', 'ACCOUNT_PORTAL_HELP_DEVELOPER_GUIDE_URL'],
    ['FAQs', 'ACCOUNT_PORTAL_HELP_FAQS_URL'],
    ['Security Best Practices', 'ACCOUNT_PORTAL_HELP_SECURITY_BEST_PRACTICES_URL'],
    ['Contact Us', 'ACCOUNT_PORTAL_HELP_CONTACT_US_URL'],
] as const;
const expiredVerificationPath = '/account/profile/email/verify/not-a-valid-token';
const expiredVerificationConsoleError = 'Failed to load resource: the server responded with a status of 410 (Gone)';

function isHttpsUrl(value: string): boolean {
    try {
        return new URL(value).protocol === 'https:';
    } catch {
        return false;
    }
}

test.beforeEach(({ page }) => {
    const observed: BrowserDiagnostics = {
        consoleErrors: [],
        cspWarnings: [],
        externalRequests: [],
        failedRequests: [],
    };
    const appOrigin = new URL(process.env.PLAYWRIGHT_BASE_URL ?? 'http://app:8080').origin;
    let expectedExpiredVerificationResponse = false;

    page.on('request', (request) => {
        if (new URL(request.url()).origin !== appOrigin) {
            observed.externalRequests.push(request.url());
        }
    });
    page.on('response', (response) => {
        const url = new URL(response.url());
        const expectedExpiredEmailLink = response.status() === 410
            && response.request().isNavigationRequest()
            && url.pathname === expiredVerificationPath;
        if (expectedExpiredEmailLink) {
            expectedExpiredVerificationResponse = true;
        }
        if (response.status() >= 400 && !expectedExpiredEmailLink) {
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

        const isExpectedExpiredVerificationError = expectedExpiredVerificationResponse
            && message.text() === expiredVerificationConsoleError
            && [page.url(), message.location().url].some((location) => {
                try {
                    const url = new URL(location, appOrigin);
                    return url.origin === appOrigin && url.pathname === expiredVerificationPath;
                } catch {
                    return false;
                }
            });
        if (isExpectedExpiredVerificationError) {
            expectedExpiredVerificationResponse = false;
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

test.afterEach(({ page }) => {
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
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
}

async function completeAccountReauthentication(page: Page): Promise<void> {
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

async function navigateAccountPage(page: Page, path: string): Promise<void> {
    await page.goto(path);
    if (new URL(page.url()).pathname === '/account/reauthenticate') {
        await completeAccountReauthentication(page);
    }

    const escapedPath = path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    await expect(page).toHaveURL(new RegExp(`${escapedPath}$`));
}

test('serves active account routes and reflects selection in accessible navigation', async ({ page }) => {
    await signIn(page);

    const navigation = page.getByRole('navigation', { name: 'Account sections' });
    const sections = [
        { name: 'Profile', href: '/account/profile', route: '/account/profile', heading: 'Profile' },
        { name: 'Multi-factor authentication', href: '/account/mfa', route: '/account/mfa', heading: 'Set up multi-factor authentication' },
        { name: 'Settings', href: '/account/settings', route: '/account/settings', heading: 'Settings' },
        { name: 'Privacy', href: '/account/privacy', route: '/account/privacy', heading: 'Privacy' },
        { name: 'Security', href: '/account/security', route: '/account/security', heading: 'Security' },
        { name: 'Sessions', href: '/account/sessions', route: '/account/sessions', heading: 'Sessions' },
        { name: 'Activity History', href: '/account/activity', route: '/account/activity', heading: 'Activity History' },
        { name: 'Connected applications', href: '/account/connected-applications', route: '/account/connected-applications', heading: 'Connected applications' },
    ];
    await expect(navigation.locator('[role="group"] > ul > li > a')).toHaveCount(sections.length);
    const groups = [
        { name: 'Profile & preferences', links: ['Profile', 'Settings'] },
        { name: 'Sign-in & security', links: ['Multi-factor authentication', 'Security', 'Sessions'] },
        { name: 'Privacy & access', links: ['Privacy', 'Activity History', 'Connected applications'] },
    ];
    for (const group of groups) {
        const groupNavigation = navigation.getByRole('group', { name: group.name });
        await expect(groupNavigation.locator(':scope > ul > li > a')).toHaveCount(group.links.length);
        for (const link of group.links) {
            await expect(groupNavigation.getByRole('link', { name: link, exact: true })).toBeVisible();
        }
    }

    for (const section of sections) {
        await navigateAccountPage(page, section.route);
        await expect(page.getByRole('heading', { name: section.heading, exact: true })).toBeVisible();
        await expect(navigation.getByRole('link', { name: section.name, exact: true })).toHaveAttribute('href', section.href);
        await expect(navigation.getByRole('link', { name: section.name, exact: true })).toHaveAttribute('aria-current', 'page');
        const accountContent = page.getByRole('region', { name: 'Account page content' });
        if (section.route === '/account') {
            await expect(accountContent.getByText('Account settings', { exact: true })).toBeVisible();
        } else {
            await expect(accountContent.getByText('Account', { exact: true })).toHaveCount(0);
        }
    }

    const closeAccount = navigation.getByRole('button', { name: /Close account/i });
    await expect(closeAccount).toBeDisabled();
    await expect(closeAccount).toContainText('Unavailable');
    await expect(closeAccount).not.toHaveAttribute('href', /.+/);
});

test('navigates between the live sections from the section navigation', async ({ page }) => {
    await signIn(page);

    const navigation = page.getByRole('navigation', { name: 'Account sections' });
    const mfaLink = navigation.getByRole('link', { name: 'Multi-factor authentication' });
    const mfaResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/mfa' && response.status() === 303,
    );
    await mfaLink.click();
    await mfaResponse;
    await expect(page).toHaveURL(/\/account\/reauthenticate$/);
    await completeAccountReauthentication(page);
    await expect(page).toHaveURL(/\/account\/mfa$/);
    await expect(page.getByRole('heading', { name: 'Set up multi-factor authentication' })).toBeVisible();
    await expect(mfaLink).toHaveAttribute('aria-current', 'page');

    const profileResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/profile' && response.status() === 200,
    );
    await navigation.getByRole('link', { name: 'Profile', exact: true }).click();
    await profileResponse;
    await expect(page).toHaveURL(/\/account\/profile$/);
    await expect(page.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
    await expect(navigation.getByRole('link', { name: 'Profile', exact: true })).toHaveAttribute('aria-current', 'page');
});

test('renders nested links only for the account page sections that exist', async ({ page }) => {
    await signIn(page);

    const navigation = page.getByRole('navigation', { name: 'Account sections' });
    const pages = [
        { path: '/account/profile', parent: 'Profile', expectedSections: ['profile-details', 'profile-photo', 'contact-details'] },
        { path: '/account/privacy', parent: 'Privacy', expectedSections: ['recorded-consent', 'network-information'] },
        { path: '/account/security', parent: 'Security', expectedSections: ['change-password', 'ip-rules', 'country-rules', 'app-passwords', 'passkeys', 'device-signins'] },
        { path: '/account/sessions', parent: 'Sessions', expectedSections: null },
        { path: '/account/settings', parent: 'Settings', expectedSections: [] },
        { path: '/account/activity', parent: 'Activity History', expectedSections: [] },
    ];

    for (const accountPage of pages) {
        await navigateAccountPage(page, accountPage.path);

        const contentSections = await page.locator('[data-section-navigation-section]').evaluateAll((sections) =>
            sections.map((section) => section.id),
        );
        const linkedSections = await navigation.locator('[data-section-navigation-link]').evaluateAll((links) =>
            links.map((link) => new URL((link as HTMLAnchorElement).href).hash.slice(1)),
        );
        expect(linkedSections).toEqual(contentSections);
        if (accountPage.expectedSections) {
            expect(contentSections).toEqual(accountPage.expectedSections);
        }
        if ('/account/sessions' === accountPage.path) {
            expect(contentSections).toContain('active-sessions');
            const showOtherSessions = contentSections.includes('sign-out-other-sessions');
            expect(showOtherSessions).toBe(linkedSections.includes('sign-out-other-sessions'));
            const signOutOtherSessionsLink = navigation.getByRole('link', { name: 'Sign out other sessions', exact: true });
            if (showOtherSessions) {
                await expect(signOutOtherSessionsLink).toBeVisible();
            } else {
                await expect(signOutOtherSessionsLink).toHaveCount(0);
            }
        }

        await expect(navigation.getByRole('link', { name: accountPage.parent, exact: true })).toHaveAttribute('aria-current', 'page');
    }
});

test('activates nested fragment links with the keyboard and tracks desktop and mobile scroll roots', async ({ page }) => {
    await page.addInitScript(() => {
        const roots: string[] = [];
        (window as SectionNavigationTestWindow).sectionNavigationObserverRoots = roots;
        const NativeObserver = window.IntersectionObserver;
        window.IntersectionObserver = class extends NativeObserver {
            constructor(callback: IntersectionObserverCallback, options?: IntersectionObserverInit) {
                roots.push(options?.root ? 'inner' : 'viewport');
                super(callback, options);
            }
        };
    });
    await signIn(page);
    await page.setViewportSize({ width: 1024, height: 700 });
    await page.goto('/account/profile');

    const navigation = page.getByRole('navigation', { name: 'Account sections' });
    const profilePhotoLink = navigation.getByRole('link', { name: 'Profile photo', exact: true });
    await profilePhotoLink.focus();
    await expect(profilePhotoLink).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/account\/profile#profile-photo$/);
    await expect(profilePhotoLink).toHaveAttribute('aria-current', 'location');
    await expect(navigation.getByRole('link', { name: 'Profile', exact: true })).toHaveAttribute('aria-current', 'page');

    await navigateAccountPage(page, '/account/security');
    await expect.poll(async () => page.evaluate(() => {
        const roots = (window as SectionNavigationTestWindow).sectionNavigationObserverRoots ?? [];

        return roots[roots.length - 1];
    })).toBe('inner');

    const securityNavigation = page.getByRole('navigation', { name: 'Account sections' });
    const passkeysLink = securityNavigation.getByRole('link', { name: 'Passkeys', exact: true });
    const deviceSigninsLink = page.locator('[data-section-navigation-link][href="#device-signins"]');
    await page.locator('#passkeys').evaluate((section) => section.scrollIntoView({ block: 'start' }));
    await expect(passkeysLink).toHaveAttribute('aria-current', 'location');
    await expect.poll(() => page.locator('[data-section-navigation-scroll-root]').evaluate((root) => root.scrollTop)).toBeGreaterThan(0);

    await page.setViewportSize({ width: 375, height: 700 });
    await expect.poll(async () => page.evaluate(() => {
        const roots = (window as SectionNavigationTestWindow).sectionNavigationObserverRoots ?? [];

        return roots[roots.length - 1];
    })).toBe('viewport');
    await page.locator('#device-signins').evaluate((section) => section.scrollIntoView({ block: 'start' }));
    await expect(deviceSigninsLink).toHaveAttribute('aria-current', 'location');
    await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(0);

    await page.setViewportSize({ width: 1024, height: 700 });
    await expect.poll(async () => page.evaluate(() => {
        const roots = (window as SectionNavigationTestWindow).sectionNavigationObserverRoots ?? [];

        return roots[roots.length - 1];
    })).toBe('inner');
    await page.locator('#device-signins').evaluate((section) => section.scrollIntoView({ block: 'start' }));
    await expect(deviceSigninsLink).toHaveAttribute('aria-current', 'location');
    await expect.poll(() => page.locator('[data-section-navigation-scroll-root]').evaluate((root) => root.scrollTop)).toBeGreaterThan(0);
});

test('renders the account shell landmarks and keeps sidebar identity private', async ({ page }) => {
    await signIn(page);
    await page.goto('/account/profile');

    const sidebar = page.getByRole('complementary', { name: 'Account sections' });
    const navigation = sidebar.getByRole('navigation', { name: 'Account sections' });
    const sidebarFooter = sidebar.locator('[data-slot="sidebar-footer"]');
    const breadcrumb = page.getByRole('navigation', { name: 'Breadcrumb' });
    const adminEmail = process.env.BROWSER_TEST_ADMIN_EMAIL;
    if (!adminEmail) {
        throw new Error('The isolated browser test account is not configured.');
    }

    await expect(sidebar).toBeVisible();
    await expect(sidebar.locator('[data-slot="sidebar-rail"]')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Toggle account navigation' })).toHaveCount(1);
    await expect(sidebar.getByRole('link', { name: 'Identity account' })).toHaveAttribute('href', '/account/profile');
    await expect(sidebar.getByText('Secure account portal', { exact: true })).toBeVisible();
    await expect(navigation.getByRole('link', { name: 'Profile' }).locator('svg')).toBeVisible();
    await expect(sidebar.getByRole('button', { name: 'Close account unavailable' })).toBeDisabled();
    await expect(sidebarFooter.getByText('Browser Test User', { exact: true })).toBeVisible();
    await expect(sidebarFooter).not.toContainText(adminEmail);
    await expect(breadcrumb.getByRole('link', { name: 'Account', exact: true })).toHaveAttribute('href', '/account/profile');
    await expect(breadcrumb.locator('[data-slot="breadcrumb-list"]')).toBeVisible();
    await expect(breadcrumb.getByText('Profile', { exact: true })).toHaveAttribute('aria-current', 'page');
    const accountContent = page.getByRole('region', { name: 'Account page content' });
    await expect(accountContent).toBeVisible();
    await expect(accountContent.getByRole('heading', { name: 'Profile', exact: true })).toBeVisible();
});

test('opens the avatar Sheet by pointer and keyboard, and omits unavailable account details', async ({ page }) => {
    await signIn(page);
    await page.goto('/account');

    const trigger = page.getByRole('button', { name: 'Open account menu' });
    const dialog = page.getByRole('dialog', { name: 'Account menu' });
    await trigger.click();
    await expect(dialog).toBeVisible();
    await expect(trigger).toHaveAttribute('aria-expanded', 'true');
    await expect(dialog.getByRole('button', { name: 'Close' })).toBeFocused();

    await expect(dialog.getByText('Browser Test User', { exact: true })).toBeVisible();
    await expect(dialog.getByText(process.env.BROWSER_TEST_ADMIN_EMAIL ?? '', { exact: true })).toBeVisible();
    await expect(dialog.getByText('Account identifier', { exact: true })).toBeVisible();
    const subjectId = dialog.getByText(/^[a-f0-9]{64}$/i);
    await expect(subjectId).toBeVisible();
    expect(await subjectId.textContent()).toMatch(/^[a-f0-9]{64}$/i);
    const dataCenter = process.env.ACCOUNT_PORTAL_DATA_CENTER?.trim();
    if (dataCenter) {
        await expect(dialog.getByText('Data center', { exact: true })).toBeVisible();
        await expect(dialog.getByText(dataCenter, { exact: true })).toBeVisible();
    } else {
        await expect(dialog.getByText('Data center', { exact: true })).toHaveCount(0);
    }
    await expect(dialog.getByText(/database id/i)).toHaveCount(0);

    for (const [label, environmentVariable] of helpDocuments) {
        const configuredUrl = process.env[environmentVariable]?.trim();
        const link = dialog.getByRole('link', { name: label, exact: true });
        if (configuredUrl && isHttpsUrl(configuredUrl)) {
            await expect(link).toHaveAttribute('href', configuredUrl);
        } else {
            await expect(link).toHaveCount(0);
        }
    }
    for (const link of await dialog.getByRole('link').all()) {
        expect(new URL((await link.getAttribute('href')) ?? '', page.url()).protocol).toBe('https:');
    }

    await dialog.getByRole('button', { name: 'Close' }).click();
    await expect(dialog).not.toBeVisible();
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');
    await expect(trigger).toBeFocused();

    await trigger.focus();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).not.toBeVisible();
    await expect(trigger).toBeFocused();
});

test('keeps section navigation and the avatar Sheet usable at narrow and desktop widths', async ({ page }) => {
    await signIn(page);
    await page.goto('/account');

    const sidebarTrigger = page.getByRole('button', { name: 'Toggle account navigation' });
    const sidebarProvider = page.locator('[data-slot="sidebar-provider"]');
    const sidebarDialog = page.getByRole('dialog', { name: 'Account sections' });
    const accountMenuTrigger = page.getByRole('button', { name: 'Open account menu' });
    const accountMenuDialog = page.getByRole('dialog', { name: 'Account menu' });
    for (const width of [320, 375, 768, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        await expect(sidebarTrigger).toBeVisible();
        await expect(accountMenuTrigger).toBeVisible();

        const layout = await page.evaluate(() => ({
            clientWidth: document.documentElement.clientWidth,
            scrollWidth: document.documentElement.scrollWidth,
        }));
        expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);

        if (width < 768) {
            await expect(sidebarDialog).not.toBeVisible();
            await sidebarTrigger.click();
            await expect(sidebarDialog).toBeVisible();
            const mobileNavigation = sidebarDialog.getByRole('navigation', { name: 'Account sections' });
            await expect(mobileNavigation).toBeVisible();
            await expect(sidebarTrigger).toHaveAttribute('aria-expanded', 'true');

            if (width === 375) {
                const settingsResponse = page.waitForResponse((response) =>
                    new URL(response.url()).pathname === '/account/settings' && response.status() === 200,
                );
                await mobileNavigation.getByRole('link', { name: 'Settings' }).click();
                await settingsResponse;
                await expect(page).toHaveURL(/\/account\/settings$/);
                await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();
                await expect(sidebarTrigger).toHaveAttribute('aria-expanded', 'false');
                await sidebarTrigger.click();
                await expect(sidebarDialog).toBeVisible();
                await expect(sidebarDialog.getByRole('link', { name: 'Settings' })).toHaveAttribute('aria-current', 'page');
            }

            await page.keyboard.press('Escape');
            await expect(sidebarDialog).not.toBeVisible();
            await expect(sidebarTrigger).toHaveAttribute('aria-expanded', 'false');
        } else {
            const navigation = page.getByRole('navigation', { name: 'Account sections' });
            const sidebar = page.getByRole('complementary', { name: 'Account sections' });
            await expect(navigation).toBeVisible();
            await sidebarTrigger.click();
            await expect(sidebarProvider).toHaveAttribute('data-state', 'collapsed');
            await expect(sidebarTrigger).toHaveAttribute('aria-expanded', 'false');
            if (width === 1440) {
                for (const label of await sidebar.locator('[data-sidebar-label]').all()) {
                    await expect(label).toBeHidden();
                }
                const profileLink = navigation.getByRole('link', { name: 'Profile' });
                await expect(profileLink).toHaveAttribute('aria-label', 'Profile');
                await expect(profileLink.locator('svg')).toBeVisible();
            }
            await sidebarTrigger.click();
            await expect(sidebarProvider).toHaveAttribute('data-state', 'expanded');
            await expect(navigation).toBeVisible();
        }

        await accountMenuTrigger.click();
        await expect(accountMenuDialog).toBeVisible();
        await expect(sidebarDialog).not.toBeVisible();
        await expect.poll(async () => {
            const sheet = await accountMenuDialog.boundingBox();
            return sheet ? sheet.x + sheet.width : Number.POSITIVE_INFINITY;
        }).toBeLessThanOrEqual(width + 1);
        await accountMenuDialog.getByRole('button', { name: 'Close' }).click();
        await expect(accountMenuDialog).not.toBeVisible();
    }
});

test('keeps profile controls labeled and shows the expired email-verification state', async ({ page }) => {
    await signIn(page);
    await page.goto('/account/profile');

    const photoInput = page.getByLabel('Choose a JPEG, PNG, or WebP image (maximum 5 MB)');
    if (await photoInput.count() > 0) {
        await expect(photoInput).toHaveAttribute('name', 'photo');
    } else {
        await expect(page.getByText('Photo processing is unavailable on this server.')).toBeVisible();
    }
    await expect(page.getByRole('textbox', { name: 'New email address' })).toHaveAttribute('autocomplete', 'email');
    await expect(page.getByRole('textbox', { name: 'Current password' })).toHaveAttribute('autocomplete', 'current-password');
    await expect(page.locator('form[action="/account/profile/email"] input[name="_csrf_token"]')).toHaveValue(/.+/);

    const verificationResponse = await page.goto('/account/profile/email/verify/not-a-valid-token');
    expect(verificationResponse?.status()).toBe(410);
    await expect(page.getByRole('status')).toContainText('This verification link is invalid, expired, already used, or belongs to a different account.');
    await expect(page.getByRole('navigation', { name: 'Account sections' }).getByRole('link', { name: 'Profile' })).toHaveAttribute('aria-current', 'page');
    await expect(page.getByRole('navigation', { name: 'Breadcrumb' }).getByText('Verify email address')).toHaveAttribute('aria-current', 'page');
    await expect(page.getByRole('button', { name: 'Confirm email change' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Return to profile' })).toHaveAttribute('href', '/account/profile');
});

test('renders an XSS-shaped display name as escaped text in the avatar Sheet', async ({ page }) => {
    await signIn(page);
    await page.goto('/account/profile/edit');

    const profileForm = page.getByRole('form', { name: 'Profile' });
    const displayName = '<script>alert(1)</script><img src=x onerror=alert(1)>';
    const csrfToken = profileForm.locator('input[type="hidden"]').first();
    await expect(csrfToken).toHaveAttribute('name', /token/);
    await expect(csrfToken).toHaveValue(/.+/);

    const initialActiveElements = await page.locator('script, img').count();
    const scriptDialogs: string[] = [];
    page.on('dialog', async (dialog) => {
        scriptDialogs.push(dialog.message());
        await dialog.dismiss();
    });

    await profileForm.getByRole('textbox', { name: 'Display name' }).fill(displayName);
    const updateResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account' && response.request().method() === 'POST',
    );
    const updateGet = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/profile/edit' && response.request().method() === 'GET',
    );
    await profileForm.getByRole('button', { name: 'Save display name' }).click();
    expect((await updateResponse).status()).toBe(303);
    expect((await updateGet).status()).toBe(200);
    await page.reload();
    await expect(page).toHaveURL(/\/account\/profile\/edit$/);
    await expect(profileForm.getByRole('textbox', { name: 'Display name' })).toHaveValue(displayName);

    const trigger = page.getByRole('button', { name: 'Open account menu' });
    const dialog = page.getByRole('dialog', { name: 'Account menu' });
    await trigger.click();
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('dd').first()).toHaveText(displayName);
    await expect(dialog.locator('script, img')).toHaveCount(0);
    expect(await page.locator('script, img').count()).toBe(initialActiveElements);
    expect(scriptDialogs).toEqual([]);

    await dialog.getByRole('button', { name: 'Close' }).click();
    await expect(dialog).not.toBeVisible();
    await profileForm.getByRole('textbox', { name: 'Display name' }).fill('Browser Test User');
    const resetResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account' && response.request().method() === 'POST',
    );
    const resetGet = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/profile/edit' && response.request().method() === 'GET',
    );
    await profileForm.getByRole('button', { name: 'Save display name' }).click();
    expect((await resetResponse).status()).toBe(303);
    expect((await resetGet).status()).toBe(200);
    await page.reload();
    await expect(profileForm.getByRole('textbox', { name: 'Display name' })).toHaveValue('Browser Test User');
});

test('posts the CSRF-protected sign-out and revokes access to the account routes', async ({ page }) => {
    await signIn(page);
    await page.goto('/account');

    await page.getByRole('button', { name: 'Open account menu' }).click();
    const dialog = page.getByRole('dialog', { name: 'Account menu' });
    const signOutForm = dialog.getByRole('form', { name: 'Sign out' });
    await expect(signOutForm.locator('input[name="_csrf_token"]')).toHaveValue(/.+/);
    await signOutForm.getByRole('button', { name: 'Sign out' }).click();

    await expect(page).toHaveURL(/\/signin$/);
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await page.goto('/account');
    await expect(page).toHaveURL(/\/signin$/);
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
});

test('renders uploaded profile photos through Avatar:Image and keeps the mobile Sheets independent', async ({ page }) => {
    await signIn(page);
    await page.goto('/account/profile');

    const photoInput = page.getByLabel('Choose a JPEG, PNG, or WebP image (maximum 5 MB)');
    test.skip(await photoInput.count() === 0, 'Profile photo processing is unavailable in this test environment.');
    await photoInput.setInputFiles({
        name: 'profile.png',
        mimeType: 'image/png',
        buffer: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/zXgAAAAASUVORK5CYII=', 'base64'),
    });

    const uploadForm = page.locator('form[action="/account/profile/photo"]');
    await expect(uploadForm.locator('input[name="_csrf_token"]')).toHaveValue(/.+/);
    const uploadResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/profile/photo' && response.request().method() === 'POST',
    );
    await uploadForm.getByRole('button', { name: 'Save profile photo' }).click();
    expect((await uploadResponse).status()).toBe(303);
    await expect(page.getByRole('img', { name: 'Your profile photo' })).toBeVisible();

    const sidebarTrigger = page.getByRole('button', { name: 'Toggle account navigation' });
    const sidebarDialog = page.getByRole('dialog', { name: 'Account sections' });
    const accountMenuTrigger = page.getByRole('button', { name: 'Open account menu' });
    const accountMenuDialog = page.getByRole('dialog', { name: 'Account menu' });
    await expect(accountMenuTrigger.locator('[data-slot="avatar-image"]')).toBeVisible();
    await page.setViewportSize({ width: 375, height: 900 });
    await sidebarTrigger.click();
    await expect(sidebarDialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(sidebarDialog).not.toBeVisible();
    await accountMenuTrigger.click();
    await expect(accountMenuDialog).toBeVisible();
    await expect(sidebarDialog).not.toBeVisible();
    await accountMenuDialog.getByRole('button', { name: 'Close' }).click();

    const removeForm = page.locator('form[action="/account/profile/photo/remove"]');
    const removeResponse = page.waitForResponse((response) =>
        new URL(response.url()).pathname === '/account/profile/photo/remove' && response.request().method() === 'POST',
    );
    await removeForm.getByRole('button', { name: 'Remove photo' }).click();
    expect((await removeResponse).status()).toBe(303);
    await expect(page.locator('[data-slot="avatar-image"]')).toHaveCount(0);
});
