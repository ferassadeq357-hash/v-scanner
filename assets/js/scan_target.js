(function () {
    const csrf = document.querySelector('#scan-target-form input[name="csrf_token"]')?.value || document.getElementById('queued-status')?.dataset.csrf || '';
    function renderProgress(process, status) {
        const states = {
            pending: {width: 12, message: 'Waiting for the scan worker', step: '1 / 3'},
            in_progress: {width: 58, message: 'Scanning pages and testing inputs', step: '2 / 3'},
            completed: {width: 100, message: 'Scan completed — report is ready', step: '3 / 3'},
            failed: {width: 100, message: 'Scan failed — check the report status', step: 'Failed'}
        };
        const state = states[status] || states.pending;
        process.dataset.scanStatus = status;
        process.className = 'scan-progress scan-progress--' + status;
        process.querySelector('[data-progress-message]').textContent = state.message;
        process.querySelector('[data-progress-step]').textContent = state.step;
        process.querySelector('[data-progress-fill]').style.width = state.width + '%';

        const stages = [...process.querySelectorAll('.scan-progress-stages span')];
        stages[0].classList.toggle('stage-done', ['pending', 'in_progress', 'completed'].includes(status));
        stages[1].classList.toggle('stage-done', ['in_progress', 'completed'].includes(status));
        stages[2].classList.toggle('stage-done', status === 'completed');
        if (status === 'failed') stages[2].textContent = 'Failed';
        else stages[2].textContent = 'Completed';

        const badge = process.closest('.target-card')?.querySelector('[data-status-badge]');
        if (badge) {
            badge.className = 'status-badge ' + status;
            badge.textContent = status.replace('_', ' ');
        }
    }
    async function pollStatuses() {
        const processes = [...document.querySelectorAll('.scan-progress[data-scan-id]')];
        if (processes.length === 0) return;
        for (const process of processes) {
            const id = process.dataset.scanId;
            if (!id) continue;
            try {
                const body = new URLSearchParams({id, csrf_token: csrf});
                const response = await fetch('scan_status.php', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body});
                if (!response.ok) continue;
                const data = await response.json();
                renderProgress(process, data.status);
                if (data.status === 'completed' || data.status === 'failed') {
                    process.removeAttribute('data-scan-id');
                }
            } catch (_) { /* next interval retries */ }
        }
    }
    pollStatuses();
    window.setInterval(pollStatuses, 1000);
    const form = document.getElementById("scan-target-form");
    if (!form) return;

    const targetName = document.getElementById("target_name");
    const targetUrl = document.getElementById("target_url");
    const scanType = document.getElementById("scan_type");

    const nameError = document.getElementById("name-error");
    const urlError = document.getElementById("url-error");
    const typeError = document.getElementById("type-error");

    function showError(field, errorEl, message) {
        field.closest(".form-group").classList.add("invalid");
        errorEl.textContent = message;
        errorEl.classList.add("visible");
    }

    function clearError(field, errorEl) {
        field.closest(".form-group").classList.remove("invalid");
        errorEl.textContent = "";
        errorEl.classList.remove("visible");
    }

    function validateUrl(url) {
        try {
            const u = new URL(url);
            return u.protocol === "http:" || u.protocol === "https:";
        } catch {
            return false;
        }
    }

    function validateField(field, errorEl, check) {
        const result = check(field.value.trim());
        if (result !== true) {
            showError(field, errorEl, result);
            return false;
        }
        clearError(field, errorEl);
        return true;
    }

    function validateForm() {
        let valid = true;

        valid &= validateField(targetName, nameError, (v) => {
            if (!v) return "Target name is required.";
            if (v.length > 255) return "Target name must be under 255 characters.";
            return true;
        });

        valid &= validateField(targetUrl, urlError, (v) => {
            if (!v) return "Target URL is required.";
            if (!validateUrl(v)) return "Please enter a valid URL (http:// or https://).";
            return true;
        });

        valid &= validateField(scanType, typeError, (v) => {
            if (!v) return "Please select a scan type.";
            return true;
        });

        return valid;
    }

    const realtimeFields = [targetName, targetUrl, scanType];
    const realtimeErrors = [nameError, urlError, typeError];

    realtimeFields.forEach((field, i) => {
        field.addEventListener("blur", function () {
            if (this.value.trim() || this.tagName === "SELECT") {
                const errorEl = realtimeErrors[i];
                const name = this.name;
                if (name === "target_name") {
                    validateField(this, errorEl, (v) => {
                        if (!v) return "Target name is required.";
                        if (v.length > 255) return "Target name must be under 255 characters.";
                        return true;
                    });
                } else if (name === "target_url") {
                    validateField(this, errorEl, (v) => {
                        if (!v) return "Target URL is required.";
                        if (!validateUrl(v)) return "Please enter a valid URL (http:// or https://).";
                        return true;
                    });
                } else if (name === "scan_type") {
                    validateField(this, errorEl, (v) => {
                        if (!v) return "Please select a scan type.";
                        return true;
                    });
                }
            }
        });
    });

    form.addEventListener("submit", function (e) {
        const btn = form.querySelector(".btn-primary");
        if (!validateForm()) {
            e.preventDefault();
            const firstInvalid = form.querySelector(".form-group.invalid");
            if (firstInvalid) {
                firstInvalid.scrollIntoView({ behavior: "smooth", block: "center" });
            }
            return;
        }
        btn.disabled = true;
        btn.innerHTML = "Starting Scan...";
    });
})();
