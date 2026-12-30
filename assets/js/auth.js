const passwordInput = document.getElementById("password");
const strengthText = document.getElementById("strength");

function getPasswordStrength(password) {
    const checks = [
        password.length >= 8,
        /[A-Z]/.test(password),
        /[a-z]/.test(password),
        /[0-9]/.test(password),
        /[^A-Za-z0-9]/.test(password)
    ];

    const score = checks.filter(Boolean).length;
    const meetsStrongRequirement =
        password.length >= 12 &&
        checks.slice(1).every(Boolean);

    if (!password || score <= 2) {
        return {
            label: "Weak",
            className: "weak"
        };
    }

    if (meetsStrongRequirement) {
        return {
            label: "Strong",
            className: "strong"
        };
    }

    return {
        label: "Good",
        className: "good"
    };
}

if (passwordInput && strengthText) {
    passwordInput.addEventListener("input", function () {
        const strength = getPasswordStrength(passwordInput.value);

        strengthText.textContent = strength.label;
        strengthText.className = strength.className;
    });
}
