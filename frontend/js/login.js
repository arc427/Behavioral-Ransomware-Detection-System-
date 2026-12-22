// BRDS-PEC SOC Operator Login Handler
document.addEventListener("DOMContentLoaded", async () => {
    const form = document.getElementById("login-form");
    const usernameInput = document.getElementById("username");
    const passwordInput = document.getElementById("password");
    const togglePwdBtn = document.getElementById("toggle-password");
    const submitBtn = document.getElementById("login-submit-btn");
    const alertBox = document.getElementById("login-alert");
    const demoBanner = document.getElementById("demo-banner");
    const demoBannerText = document.getElementById("demo-banner-text");

    const API_BASE = (window.location.protocol === "file:") ? "http://127.0.0.1:5000" : "";
    let lockoutTimer = null;

    function showAlert(message, type = "error") {
        alertBox.textContent = message;
        alertBox.className = `login-alert ${type}`;
        alertBox.style.display = "block";
    }

    function clearAlert() {
        alertBox.style.display = "none";
        alertBox.textContent = "";
    }

    function startLockoutCountdown(seconds) {
        if (lockoutTimer) clearInterval(lockoutTimer);
        let remaining = Math.max(1, Number(seconds) || 60);
        submitBtn.disabled = true;

        const tick = () => {
            if (remaining <= 0) {
                clearInterval(lockoutTimer);
                lockoutTimer = null;
                submitBtn.disabled = false;
                showAlert("Lockout period ended. You may attempt authentication again.", "warning");
                return;
            }
            showAlert(`Account temporarily locked due to repeated failed logins. Retry in ${remaining}s.`, "error");
            remaining -= 1;
        };
        tick();
        lockoutTimer = setInterval(tick, 1000);
    }

    // Check URL query for session timeout notice
    const params = new URLSearchParams(window.location.search);
    if (params.get("expired") === "1") {
        showAlert("Your SOC session expired due to inactivity. Please re-authenticate.", "warning");
    } else if (params.get("logged_out") === "1") {
        showAlert("You have been signed out cleanly.", "info");
    }

    // Toggle password visibility
    if (togglePwdBtn) {
        togglePwdBtn.addEventListener("click", () => {
            const isHidden = passwordInput.type === "password";
            passwordInput.type = isHidden ? "text" : "password";
            togglePwdBtn.innerHTML = isHidden
                ? '<i data-lucide="eye-off"></i>'
                : '<i data-lucide="eye"></i>';
            lucide.createIcons();
        });
    }

    // Query session status & demo mode hint
    try {
        const res = await fetch(`${API_BASE}/api/auth/session`, { credentials: "same-origin" });
        if (res.ok) {
            const data = await res.json();
            if (data.authenticated) {
                window.location.replace("/");
                return;
            }
            if (data.demo_mode && demoBanner && demoBannerText) {
                const demoUser = data.demo_username || "soc-analyst";
                demoBannerText.textContent = `Demo Auth Active (BRDS_ALLOW_DEMO_AUTH=1) — Username: ${demoUser}`;
                demoBanner.style.display = "flex";
            }
        }
    } catch (err) {
        showAlert("Cannot reach BRDS-PEC backend API. Ensure python backend/app.py is running.", "error");
    }

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (lockoutTimer) return;
        clearAlert();

        const username = usernameInput.value.trim();
        const password = passwordInput.value;
        if (!username || !password) {
            showAlert("Please enter both username and password.", "error");
            return;
        }

        submitBtn.disabled = true;
        try {
            const res = await fetch(`${API_BASE}/api/auth/login`, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password }),
            });
            const data = await res.json().catch(() => ({}));

            if (res.ok && data.status === "authenticated") {
                window.location.replace("/");
                return;
            }

            if (res.status === 429 && data.retry_after_seconds) {
                startLockoutCountdown(data.retry_after_seconds);
                return;
            }

            showAlert(data.message || "Authentication failed.", "error");
            passwordInput.value = "";
            passwordInput.focus();
        } catch (err) {
            showAlert("Network error communicating with authentication service.", "error");
        } finally {
            if (!lockoutTimer) submitBtn.disabled = false;
        }
    });
});
