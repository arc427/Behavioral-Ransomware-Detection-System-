// BRDS-PEC Session Guard, Header Operator Badge, and Security Audit Modal
(function () {
    const API_BASE = (window.location.protocol === "file:") ? "http://127.0.0.1:5000" : "";

    window.BRDS_SESSION = {
        authenticated: false,
        username: null,
        displayName: null,
        role: null,
        csrfToken: null,
    };

    window.handleUnauthorized = function (expired = true) {
        if (window.location.pathname !== "/login") {
            const suffix = expired ? "?expired=1" : "";
            window.location.replace(`/login${suffix}`);
        }
    };

    async function syncSession() {
        try {
            const res = await fetch(`${API_BASE}/api/auth/session`, { credentials: "same-origin" });
            if (!res.ok) {
                window.handleUnauthorized(false);
                return;
            }
            const data = await res.json();
            if (!data.authenticated) {
                window.handleUnauthorized(Boolean(data.expired));
                return;
            }

            window.BRDS_SESSION = {
                authenticated: true,
                username: data.username,
                displayName: data.display_name,
                role: data.role,
                csrfToken: data.csrf_token,
            };

            const badgeEl = document.getElementById("operator-username-text");
            if (badgeEl) {
                badgeEl.innerText = data.username;
                badgeEl.title = `${data.display_name || data.username} (${data.role || "SOC_OPERATOR"})`;
            }
        } catch (e) {
            // Backend offline handled gracefully by individual panels
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        syncSession();

        const logoutBtn = document.getElementById("logout-btn");
        if (logoutBtn) {
            logoutBtn.addEventListener("click", async () => {
                try {
                    await fetch(`${API_BASE}/api/auth/logout`, {
                        method: "POST",
                        credentials: "same-origin",
                        headers: {
                            "X-CSRF-Token": window.BRDS_SESSION.csrfToken || "",
                        },
                    });
                } catch (e) {
                    // Ignore network failure during sign-out
                } finally {
                    window.location.replace("/login?logged_out=1");
                }
            });
        }

        // Security Audit Log Modal handlers
        const auditBtn = document.getElementById("open-audit-btn");
        const auditModal = document.getElementById("audit-modal");
        const auditCloseBtn = document.getElementById("audit-modal-close-btn");
        const auditList = document.getElementById("auth-audit-list");

        async function loadAuditLogs() {
            if (!auditList) return;
            auditList.innerHTML = '<div style="color: var(--text-muted); padding: 1rem;">Loading forensic audit trail...</div>';
            try {
                const res = await fetch(`${API_BASE}/api/auth/audit?limit=40`, { credentials: "same-origin" });
                if (res.status === 401) {
                    window.handleUnauthorized(true);
                    return;
                }
                const data = await res.json();
                const items = data.items || [];
                if (items.length === 0) {
                    auditList.innerHTML = '<div style="color: var(--text-muted); padding: 1rem;">No audit events recorded yet.</div>';
                    return;
                }
                auditList.innerHTML = "";
                items.forEach((ev) => {
                    const row = document.createElement("div");
                    row.className = "audit-row";
                    const isAlertEvent = ev.event_type.includes("LOCKED") || ev.event_type.includes("FAILED") || ev.event_type.includes("CONTAINMENT");
                    const badgeClass = ev.event_type.includes("LOCKED") || ev.event_type.includes("FAILED")
                        ? "audit-badge danger"
                        : (ev.event_type.includes("CONTAINMENT") ? "audit-badge warning" : "audit-badge ok");
                    const ts = (ev.timestamp_utc || "").replace("T", " ").slice(0, 19) + "Z";

                    row.innerHTML = `
                        <div class="audit-row-top">
                            <span class="${badgeClass}">${ev.event_type}</span>
                            <span class="audit-user">${ev.username}</span>
                            <span class="audit-time">${ts}</span>
                        </div>
                        <div class="audit-details">${ev.details || "-"} <span style="opacity:0.6;">(${ev.ip_address || "local"})</span></div>
                    `;
                    if (isAlertEvent) row.style.borderLeftColor = "var(--accent-amber)";
                    auditList.appendChild(row);
                });
            } catch (err) {
                auditList.innerHTML = '<div style="color: var(--accent-crimson); padding: 1rem;">Failed to load audit log.</div>';
            }
        }

        if (auditBtn && auditModal) {
            auditBtn.addEventListener("click", () => {
                auditModal.classList.add("show");
                loadAuditLogs();
            });
        }
        if (auditCloseBtn && auditModal) {
            auditCloseBtn.addEventListener("click", () => auditModal.classList.remove("show"));
            auditModal.addEventListener("click", (e) => {
                if (e.target === auditModal) auditModal.classList.remove("show");
            });
        }
    });
})();
