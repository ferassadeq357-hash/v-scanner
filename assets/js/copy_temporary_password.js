document.addEventListener('DOMContentLoaded', () => {
    const passwordInput = document.getElementById('staff-temp-password');
    const visibilityButton = document.querySelector('[data-toggle-staff-password]');
    if (passwordInput && visibilityButton) {
        const openEye = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
        const closedEye = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18M10.6 5.2A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a15 15 0 0 1-3.1 3.8M6.2 6.2C3.5 8.1 2 12 2 12s3.6 7 10 7a10 10 0 0 0 3.5-.6"/></svg>';
        visibilityButton.addEventListener('click', () => {
            const show = passwordInput.type === 'password';
            passwordInput.type = show ? 'text' : 'password';
            visibilityButton.innerHTML = show ? openEye : closedEye;
            visibilityButton.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
            visibilityButton.setAttribute('aria-pressed', String(show));
            passwordInput.focus();
        });
    }

    const button = document.querySelector('[data-copy-temporary-password]');
    const password = document.getElementById('created-temp-password');
    if (!button || !password) return;

    button.addEventListener('click', async () => {
        const value = password.textContent || '';
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(value);
            } else {
                const temporary = document.createElement('textarea');
                temporary.value = value;
                temporary.setAttribute('readonly', '');
                temporary.style.position = 'fixed';
                temporary.style.opacity = '0';
                document.body.appendChild(temporary);
                temporary.select();
                const copied = document.execCommand('copy');
                temporary.remove();
                if (!copied) throw new Error('Copy failed');
            }
            button.textContent = 'Copied';
            window.setTimeout(() => { button.textContent = 'Copy password'; }, 1800);
        } catch (_) {
            button.textContent = 'Select password to copy';
        }
    });
});
