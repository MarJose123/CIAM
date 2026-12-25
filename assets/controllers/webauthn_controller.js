import { Controller } from '@hotwired/stimulus';

const decodeBase64Url = (value) => {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes.buffer;
};

const encodeBase64Url = (buffer) => {
    const bytes = new Uint8Array(buffer);
    const chunks = [];

    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
        chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 0x8000)));
    }

    return btoa(chunks.join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};

const publicKeyOptions = (options) => {
    const result = {
        ...options,
        challenge: decodeBase64Url(options.challenge),
    };

    if (options.user) {
        result.user = { ...options.user, id: decodeBase64Url(options.user.id) };
    }

    for (const key of ['allowCredentials', 'excludeCredentials']) {
        if (Array.isArray(options[key])) {
            result[key] = options[key].map((descriptor) => ({
                ...descriptor,
                id: decodeBase64Url(descriptor.id),
            }));
        }
    }

    return result;
};

const serializeCredential = (credential) => {
    const response = credential.response;
    const serializedResponse = {
        clientDataJSON: encodeBase64Url(response.clientDataJSON),
    };

    if ('attestationObject' in response) {
        serializedResponse.attestationObject = encodeBase64Url(response.attestationObject);
        serializedResponse.transports = response.getTransports?.() ?? [];
    } else {
        serializedResponse.authenticatorData = encodeBase64Url(response.authenticatorData);
        serializedResponse.signature = encodeBase64Url(response.signature);
        serializedResponse.userHandle = response.userHandle === null ? null : encodeBase64Url(response.userHandle);
    }

    return {
        id: credential.id,
        rawId: encodeBase64Url(credential.rawId),
        type: credential.type,
        response: serializedResponse,
    };
};

export default class extends Controller {
    static targets = ['button', 'status', 'password', 'label'];

    static values = {
        mode: String,
        optionsUrl: String,
        finishUrl: String,
        csrfToken: String,
        passwordRequired: { type: Boolean, default: true },
    };

    connect() {
        const method = this.modeValue === 'register' ? 'create' : 'get';
        this.unsupported = !window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials[method] !== 'function';

        if (this.unsupported) {
            this.buttonTarget.disabled = true;
            this.setStatus('Passkeys are not supported by this browser. Use the available password or authenticator-code option instead.');
        }
    }

    async perform() {
        if (this.busy || this.unsupported) {
            return;
        }

        this.busy = true;
        this.buttonTarget.disabled = true;
        this.setStatus(this.modeValue === 'register' ? 'Preparing passkey setup…' : 'Preparing passkey verification…');

        try {
            if (this.modeValue === 'register') {
                await this.register();
            } else {
                await this.authenticate();
            }
        } catch (error) {
            this.setStatus(error.name === 'NotAllowedError'
                ? 'The passkey request was canceled or could not be completed. Try again or use another sign-in method.'
                : error.name === 'Error' ? error.message : 'The passkey request could not be completed. Try again.');
        } finally {
            if (this.hasPasswordTarget) {
                this.passwordTarget.value = '';
            }

            this.busy = false;
            if (this.buttonTarget.isConnected) {
                this.buttonTarget.disabled = this.unsupported;
            }
        }
    }

    async register() {
        let password = this.hasPasswordTarget ? this.passwordTarget.value : '';
        const label = this.labelTarget.value.trim();
        if ((this.passwordRequiredValue && !password) || !label) {
            throw new Error(this.passwordRequiredValue
                ? 'Enter your current password and a name for this passkey.'
                : 'Enter a name for this passkey.');
        }

        let options = await this.requestJson(
            this.optionsUrlValue,
            this.passwordRequiredValue ? { current_password: password } : {},
        );
        password = '';
        const publicKey = publicKeyOptions(options);
        options = null;

        let credential = await navigator.credentials.create({ publicKey });
        publicKey.challenge = null;
        publicKey.user.id = null;
        if (!credential) {
            throw new Error('No passkey was created. Try again.');
        }

        let serializedCredential = serializeCredential(credential);
        credential = null;
        const result = await this.requestJson(this.finishUrlValue, { credential: serializedCredential, label });
        serializedCredential = null;
        if (result.ok !== true) {
            throw new Error('Passkey setup could not be completed. Try again.');
        }

        this.setStatus('Passkey added. Refreshing your registered passkeys.');
        window.location.reload();
    }

    async authenticate() {
        let options = await this.requestJson(this.optionsUrlValue);
        const publicKey = publicKeyOptions(options);
        options = null;

        let credential = await navigator.credentials.get({ publicKey });
        publicKey.challenge = null;
        if (!credential) {
            throw new Error('No passkey was returned. Try again or use an authenticator code.');
        }

        let serializedCredential = serializeCredential(credential);
        credential = null;
        const response = await fetch(this.finishUrlValue, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': this.csrfTokenValue,
            },
            body: JSON.stringify(serializedCredential),
        });
        serializedCredential = null;

        if (response.redirected) {
            const redirectUrl = new URL(response.url, window.location.href);
            if (redirectUrl.pathname !== window.location.pathname) {
                window.location.assign(redirectUrl.href);
                return;
            }

            throw new Error('Passkey verification failed. Try again or use an authenticator code.');
        }

        const payload = await response.json().catch(() => null);
        throw new Error(payload?.error || 'Passkey verification could not be completed. Try an authenticator code.');
    }

    async requestJson(url, body = null) {
        const headers = {
            'Accept': 'application/json',
            'X-CSRF-Token': this.csrfTokenValue,
        };
        const request = {
            method: 'POST',
            credentials: 'same-origin',
            headers,
        };

        if (body !== null) {
            headers['Content-Type'] = 'application/json';
            request.body = JSON.stringify(body);
        }

        const response = await fetch(url, request);
        const payload = await response.json().catch(() => null);
        if (!response.ok) {
            throw new Error(payload?.error || 'The passkey request could not be verified. Try again.');
        }
        if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
            throw new Error('The passkey request returned an invalid response. Try again.');
        }

        return payload;
    }

    setStatus(message) {
        this.statusTarget.textContent = message;
    }
}