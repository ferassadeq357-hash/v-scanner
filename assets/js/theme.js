(() => {
    const storageKey = 'vscanner-theme';
    let savedTheme = 'dark';
    try {
        savedTheme = localStorage.getItem(storageKey) === 'light' ? 'light' : 'dark';
    } catch (_) { /* Keep the default theme if storage is unavailable. */ }

    document.documentElement.dataset.theme = savedTheme;

    function makeToggle() {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'theme-toggle theme-toggle--floating';
        button.dataset.themeToggle = '';
        button.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"></svg>';
        document.body.appendChild(button);
        return button;
    }

    function init() {
        let toggles = [...document.querySelectorAll('[data-theme-toggle]')];
        if (toggles.length === 0) toggles = [makeToggle()];

        const update = () => {
            const theme = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
            toggles.forEach((button) => {
                const icon = button.querySelector('svg');
                if (icon) {
                    icon.innerHTML = theme === 'dark'
                        ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/>'
                        : '<path d="M20.5 15.5A8.5 8.5 0 0 1 8.5 3.5 8.5 8.5 0 1 0 20.5 15.5Z"/><path d="M16 3v4m-2-2h4"/>';
                }
                button.setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'night'} mode`);
                button.setAttribute('title', `Switch to ${theme === 'dark' ? 'light' : 'night'} mode`);
                button.setAttribute('aria-pressed', String(theme === 'light'));
            });
        };

        toggles.forEach((button) => button.addEventListener('click', () => {
            const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
            document.documentElement.dataset.theme = next;
            try { localStorage.setItem(storageKey, next); } catch (_) { /* Theme still changes for this page. */ }
            update();
        }));
        update();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
    else init();
})();
