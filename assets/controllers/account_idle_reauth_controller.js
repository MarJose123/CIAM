import { Controller } from '@hotwired/stimulus';

const ACTIVITY_THROTTLE_MS = 15_000;
const STATUS_RETRY_MS = 5_000;
const STATUS_RETRY_LIMIT = 3;

export default class extends Controller {
    static values = {
        statusUrl: String,
        activityUrl: String,
        csrfToken: String,
        timeout: Number,
    };

    connect() {
        this.statusTimer = null;
        this.statusRetryTimer = null;
        this.expiryTimer = null;
        this.statusPending = false;
        this.statusRefreshRequested = false;
        this.statusRetryCount = 0;
        this.activityPending = false;
        this.refreshing = false;
        this.formSubmissionPending = false;
        this.lastActivityRequestAt = null;
        this.expiryPending = false;
        this.lastScrollPosition = { x: window.scrollX, y: window.scrollY };
        this.onMeaningfulActivity = (event) => {
            if (event.type === 'scroll') {
                if (window.scrollX === this.lastScrollPosition.x && window.scrollY === this.lastScrollPosition.y) {
                    return;
                }
                this.lastScrollPosition = { x: window.scrollX, y: window.scrollY };
            }

            this.sendActivity();
        };
        this.onVisibilityChange = () => {
            if (document.visibilityState === 'visible') {
                if (this.expiryPending) {
                    this.expiryPending = false;
                    this.expiryTimer = window.setTimeout(() => this.refreshProtectedPage(), STATUS_RETRY_MS * 2);
                }
                this.refreshStatus();
            }
        };
        this.onFormSubmit = (event) => {
            const form = event.target;
            if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== 'post') {
                return;
            }
            if (this.formSubmissionPending) {
                event.preventDefault();
                return;
            }
            if (this.refreshing) {
                return;
            }

            this.refreshing = true;
            window.clearTimeout(this.statusTimer);
            window.clearTimeout(this.statusRetryTimer);
            window.clearTimeout(this.expiryTimer);
            if (!this.statusPending && !this.activityPending) {
                return;
            }

            event.preventDefault();
            this.formSubmissionPending = true;
            void this.submitAfterPendingRequests(form, event.submitter);
        };

        for (const eventName of ['pointerdown', 'keydown', 'input', 'touchstart', 'scroll']) {
            window.addEventListener(eventName, this.onMeaningfulActivity, { passive: true });
        }
        document.addEventListener('visibilitychange', this.onVisibilityChange);
        document.addEventListener('submit', this.onFormSubmit);
        this.scheduleServerInterval(this.timeoutValue);
        this.refreshStatus();
    }

    disconnect() {
        window.clearTimeout(this.statusTimer);
        window.clearTimeout(this.statusRetryTimer);
        window.clearTimeout(this.expiryTimer);
        this.statusRequest?.abort();
        this.activityRequest?.abort();
        this.statusRequest = null;
        this.activityRequest = null;
        this.statusPending = false;
        this.statusRefreshRequested = false;
        this.statusRetryCount = 0;
        this.activityPending = false;
        this.expiryPending = false;

        for (const eventName of ['pointerdown', 'keydown', 'input', 'touchstart', 'scroll']) {
            window.removeEventListener(eventName, this.onMeaningfulActivity);
        }
        document.removeEventListener('visibilitychange', this.onVisibilityChange);
        document.removeEventListener('submit', this.onFormSubmit);
        this.formSubmissionPending = false;
    }

    async submitAfterPendingRequests(form, submitter) {
        while (this.statusPending || this.activityPending) {
            await new Promise((resolve) => window.setTimeout(resolve, 10));
        }

        this.formSubmissionPending = false;
        if (!this.element.isConnected || !form.isConnected) {
            return;
        }

        if (submitter instanceof HTMLElement && form.contains(submitter)) {
            form.requestSubmit(submitter);
        } else {
            form.requestSubmit();
        }
    }

    async refreshStatus() {
        if (this.refreshing || !this.element.isConnected || document.visibilityState !== 'visible') {
            return;
        }
        if (this.statusPending) {
            this.statusRefreshRequested = true;
            return;
        }

        window.clearTimeout(this.statusRetryTimer);
        this.statusRetryTimer = null;
        this.statusPending = true;
        const request = new AbortController();
        this.statusRequest = request;
        let statusSucceeded = false;

        try {
            const url = new URL(this.statusUrlValue, window.location.href);
            if (url.origin !== window.location.origin) {
                throw new Error('Status URL must be same-origin.');
            }

            const response = await fetch(url, {
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { Accept: 'application/json' },
                signal: request.signal,
            });
            const status = await response.json();
            if (!this.element.isConnected || request.signal.aborted) {
                return;
            }

            if (
                status.reauthentication_required
                || status.state === 'reauthentication_required'
                || status.state === 'unavailable'
            ) {
                this.refreshProtectedPage();
                return;
            }

            if (response.status !== 200) {
                throw new Error('Status request failed.');
            }

            if (
                status.state !== 'fresh'
                || status.idle_timeout_seconds !== this.timeoutValue
                || !Number.isInteger(status.remaining_seconds)
                || status.remaining_seconds < 1
                || status.remaining_seconds > this.timeoutValue
            ) {
                throw new Error('Status response was invalid.');
            }

            statusSucceeded = true;
            this.statusRetryCount = 0;
            this.scheduleServerInterval(status.remaining_seconds);
        } catch {
            if (this.element.isConnected && !request.signal.aborted) {
                this.scheduleStatusRetry();
            }
        } finally {
            if (this.statusRequest === request) {
                this.statusRequest = null;
                this.statusPending = false;
            }
            if (statusSucceeded && this.statusRefreshRequested && this.element.isConnected) {
                this.statusRefreshRequested = false;
                this.refreshStatus();
            } else if (this.statusRequest === null) {
                this.statusRefreshRequested = false;
            }
        }
    }

    async sendActivity() {
        if (
            this.activityPending
            || this.refreshing
            || !this.element.isConnected
            || document.visibilityState !== 'visible'
            || (this.lastActivityRequestAt !== null && Date.now() - this.lastActivityRequestAt < ACTIVITY_THROTTLE_MS)
        ) {
            return;
        }

        this.activityPending = true;
        this.lastActivityRequestAt = Date.now();
        const request = new AbortController();
        this.activityRequest = request;

        try {
            const url = new URL(this.activityUrlValue, window.location.href);
            if (url.origin !== window.location.origin) {
                throw new Error('Activity URL must be same-origin.');
            }

            const response = await fetch(url, {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                body: new URLSearchParams({ _csrf_token: this.csrfTokenValue }),
                signal: request.signal,
            });
            if (!this.element.isConnected || request.signal.aborted) {
                return;
            }

            if (response.status === 409 || response.status === 403) {
                this.refreshProtectedPage();
                return;
            }
            if (response.status !== 204) {
                this.scheduleStatusRetry();
                return;
            }

            this.scheduleServerInterval(this.timeoutValue);
            this.refreshStatus();
        } catch {
            if (this.element.isConnected && !request.signal.aborted) {
                this.scheduleStatusRetry();
            }
        } finally {
            if (this.activityRequest === request) {
                this.activityRequest = null;
                this.activityPending = false;
            }
        }
    }

    scheduleServerInterval(remainingSeconds) {
        if (this.refreshing) {
            return;
        }

        const delay = remainingSeconds * 1000;
        window.clearTimeout(this.statusTimer);
        window.clearTimeout(this.expiryTimer);
        this.expiryPending = false;
        this.statusTimer = window.setTimeout(() => {
            this.statusTimer = null;
            this.refreshStatus();
        }, delay);
        this.expiryTimer = window.setTimeout(() => {
            this.expiryTimer = null;
            if (document.visibilityState === 'visible') {
                this.refreshProtectedPage();
            } else {
                this.expiryPending = true;
            }
        }, delay + STATUS_RETRY_MS * 2);
    }

    scheduleStatusRetry() {
        if (
            this.statusRetryTimer !== null
            || this.statusRetryCount >= STATUS_RETRY_LIMIT
            || !this.element.isConnected
            || this.refreshing
        ) {
            return;
        }

        this.statusRetryCount += 1;
        this.statusRetryTimer = window.setTimeout(() => {
            this.statusRetryTimer = null;
            this.refreshStatus();
        }, STATUS_RETRY_MS);
    }

    refreshProtectedPage() {
        if (this.refreshing) {
            return;
        }

        this.refreshing = true;
        window.location.reload();
    }
}