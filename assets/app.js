import './stimulus_bootstrap.js';
/*
 * Welcome to your app's main JavaScript file!
 *
 * We recommend including the built version of this JavaScript file
 * (and its CSS file) in your base layout (base.html.twig).
 */

// any CSS you import will output into a single css file (app.css in this case)
import './styles/app.css';

const signInForm = document.querySelector('[data-email-first-signin]');

if (signInForm instanceof HTMLFormElement) {
    const emailStep = signInForm.querySelector('[data-signin-step="email"]');
    const passwordStep = signInForm.querySelector('[data-signin-step="password"]');
    const emailInput = signInForm.querySelector('#email');
    const passwordInput = signInForm.querySelector('#password');
    const nextButton = signInForm.querySelector('[data-signin-next]');
    const backButton = signInForm.querySelector('[data-signin-back]');
    const submitButton = signInForm.querySelector('[data-signin-submit]');
    const emailSummary = signInForm.querySelector('[data-signin-email-summary]');
    const emailSummaryValue = signInForm.querySelector('[data-signin-email-value]');
    const status = signInForm.querySelector('[data-signin-status]');

    if (
        emailStep instanceof HTMLElement
        && passwordStep instanceof HTMLElement
        && emailInput instanceof HTMLInputElement
        && passwordInput instanceof HTMLInputElement
        && nextButton instanceof HTMLButtonElement
        && backButton instanceof HTMLButtonElement
        && submitButton instanceof HTMLButtonElement
        && emailSummary instanceof HTMLElement
        && emailSummaryValue instanceof HTMLElement
        && status instanceof HTMLElement
    ) {
        const showStep = (step, moveFocus = true) => {
            const passwordActive = step === 'password';
            emailStep.hidden = passwordActive;
            passwordStep.hidden = !passwordActive;
            nextButton.hidden = passwordActive;
            submitButton.hidden = !passwordActive;
            emailSummary.hidden = !passwordActive;
            emailSummaryValue.textContent = emailInput.value.trim();
            status.textContent = passwordActive
                ? 'Step 2 of 2. Enter your password.'
                : 'Step 1 of 2. Enter your email address.';

            if (!moveFocus) {
                return;
            }

            if (passwordActive) {
                passwordInput.focus();
            } else {
                emailInput.focus();
            }
        };

        const advanceToPassword = () => {
            if (emailInput.reportValidity()) {
                showStep('password');
            }
        };

        emailInput.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' && !event.isComposing) {
                event.preventDefault();
                advanceToPassword();
            }
        });
        nextButton.addEventListener('click', advanceToPassword);
        backButton.addEventListener('click', () => showStep('email'));
        signInForm.addEventListener('submit', (event) => {
            if (!emailStep.hidden) {
                event.preventDefault();
                advanceToPassword();
            }
        });

        const initialStep = signInForm.dataset.hasError === 'true' ? 'password' : 'email';
        showStep(initialStep, initialStep === 'password');
    }
}

document.querySelectorAll('[data-password-toggle]').forEach((toggle) => {
    if (!(toggle instanceof HTMLButtonElement)) {
        return;
    }

    const targetId = toggle.getAttribute('aria-controls');
    const passwordInput = targetId === null ? null : document.getElementById(targetId);

    if (!(passwordInput instanceof HTMLInputElement)) {
        return;
    }

    const showIcon = toggle.querySelector('[data-password-icon="show"]');
    const hideIcon = toggle.querySelector('[data-password-icon="hide"]');

    if (!(showIcon instanceof SVGElement) || !(hideIcon instanceof SVGElement)) {
        return;
    }

    toggle.addEventListener('click', () => {
        const showPassword = passwordInput.type === 'password';
        passwordInput.type = showPassword ? 'text' : 'password';
        toggle.setAttribute('aria-pressed', String(showPassword));
        toggle.setAttribute('aria-label', showPassword ? 'Hide password' : 'Show password');
        showIcon.toggleAttribute('hidden', showPassword);
        hideIcon.toggleAttribute('hidden', !showPassword);
    });
});
