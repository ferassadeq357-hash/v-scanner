document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('input[type="password"]:not([data-no-visibility])').forEach((input) => {
        const wrapper = document.createElement('div');
        wrapper.className = 'password-field';
        input.parentNode.insertBefore(wrapper, input);
        wrapper.appendChild(input);

        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'password-toggle';
        const eyeOpen = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
        const eyeClosed = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18M10.6 5.2A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a15 15 0 0 1-3.1 3.8M6.2 6.2C3.5 8.1 2 12 2 12s3.6 7 10 7a10 10 0 0 0 3.5-.6"/></svg>';
        button.innerHTML = eyeClosed;
        button.setAttribute('aria-label', 'Show password');
        button.setAttribute('aria-pressed', 'false');
        button.addEventListener('click', () => {
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.innerHTML = show ? eyeOpen : eyeClosed;
            button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
            button.setAttribute('aria-pressed', String(show));
            input.focus();
        });
        wrapper.appendChild(button);
    });

    document.querySelectorAll('.login-page input').forEach((input) => {
        const update = () => {
            input.classList.toggle('has-value', input.value.length > 0);
            const form = input.closest('form');
            if (form) form.classList.toggle('has-entry', Boolean(form.querySelector('input:not([type="hidden"]).has-value')));
        };
        input.addEventListener('input', update);
        update();
    });
});
