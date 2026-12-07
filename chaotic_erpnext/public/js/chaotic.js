/*
 * Chaotic sign-in and device management.
 *
 * The password never leaves this page: it is stretched with PBKDF2, and only a
 * Groth16 proof about the result is sent. The local agent signs the same
 * challenge, with this PC's boot measurements, using the TPM.
 */
(function () {
    "use strict";

    const SNARK_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const MIN_ITERATIONS = 600000;
    const MIN_PASSWORD = 12;
    const AGENT = "http://127.0.0.1:8765";
    const ASSETS = "/assets/chaotic_erpnext/";
    const SESSION_KEY = "chaotic_device_session";
    const EMAIL_KEY = "chaotic_last_email";      // not secret; only prefills the sign-in form
    // Fingerprint of the circuit files, set by the page; keeps cached copies honest.
    const CIRCUIT_VERSION = (document.currentScript && document.currentScript.dataset.version) || "";
    const circuitUrl = (name) => ASSETS + "zk/" + name + (CIRCUIT_VERSION ? "?v=" + CIRCUIT_VERSION : "");

    const MESSAGES = {
        denied: "That did not work. Check your email and password, and that this PC is set up.",
        pcr_mismatch: "This PC's start-up state has changed since it was set up (for example after a " +
            "firmware or boot update). Open My devices to set it up again.",
        challenge_expired: "That took too long. Please try again.",
        rate_limited: "Too many attempts. Wait a minute and try again.",
        unavailable: "The sign-in service is not reachable right now.",
        not_found: "That device was not found.",
    };

    // -- timing (benchmark only) -----------------------------------------
    // Off unless localStorage.chaotic_debug is "1". Sign-in timings are kept in
    // localStorage.chaotic_timings on this browser only; nothing is sent anywhere.

    const TIMINGS_KEY = "chaotic_timings";
    const DEBUG = (() => {
        try { return window.localStorage.getItem("chaotic_debug") === "1"; } catch (error) { return false; }
    })();
    let timing = null;      // phases of the sign-in in progress

    async function measure(phase, work) {
        if (!DEBUG || !timing) return work();
        const started = performance.now();
        try {
            return await work();
        } finally {
            timing[phase] = Math.round(performance.now() - started);
        }
    }

    function cacheState(name) {
        // transferSize 0 means the file came from the browser cache.
        const entry = performance.getEntriesByType("resource").filter((e) => e.name.includes(name)).pop();
        return entry ? { bytes: entry.encodedBodySize, from_cache: entry.transferSize === 0 } : null;
    }

    function saveTiming() {
        if (!DEBUG || !timing) return;
        timing.zkey = cacheState("auth.zkey");
        timing.wasm = cacheState("auth.wasm");
        timing.at = new Date().toISOString();
        timing.browser = navigator.userAgent;
        try {
            const all = JSON.parse(window.localStorage.getItem(TIMINGS_KEY) || "[]");
            all.push(timing);
            window.localStorage.setItem(TIMINGS_KEY, JSON.stringify(all));
            console.table(all.map(({ zkey, wasm, browser, ...phases }) => phases));
        } catch (error) {
            /* storage full or blocked: timing is optional */
        }
    }

    // -- plumbing ---------------------------------------------------------

    async function call(method, args) {
        const response = await fetch("/api/method/chaotic_erpnext.api." + method, {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Frappe-CSRF-Token": (window.frappe && window.frappe.csrf_token) || "",
            },
            body: JSON.stringify(args || {}),
        });
        const data = await response.json().catch(() => ({}));
        if (response.status === 429) throw new Error(MESSAGES.rate_limited);
        if (response.status === 403) throw new Error("Your access has expired. Start again.");
        if (!response.ok || !data.message) {
            // Show the site's own explanation and status, so a fault can be found.
            const reason = serverReason(data);
            throw new Error("The site could not complete the request (error " + response.status + ")" +
                (reason ? ": " + reason : "."));
        }
        return data.message;
    }

    function serverReason(data) {
        try {
            const text = JSON.parse(data._server_messages || "[]")
                .map((item) => JSON.parse(item).message).join(" ");
            return text.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() ||
                (data.exc_type ? String(data.exc_type) : "");
        } catch (error) {
            return data.exc_type ? String(data.exc_type) : "";
        }
    }

    function succeed(result) {
        if (!result.success) throw new Error(MESSAGES[result.error] || MESSAGES.denied);
        return result;
    }

    async function agentStatus() {
        try {
            const response = await fetch(AGENT + "/status", { cache: "no-store" });
            return response.ok ? await response.json() : null;
        } catch (error) {
            return null;
        }
    }

    async function agentQuote(issued) {
        let response;
        try {
            response = await fetch(AGENT + "/quote", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ challenge: issued.challenge, user: issued.user, purpose: issued.purpose }),
            });
        } catch (error) {
            throw new Error("Cannot reach the Chaotic agent. Check that it is installed for this site " +
                "and running, and that your browser allows this page to reach apps on this PC.");
        }
        const data = await response.json().catch(() => ({}));
        if (response.status === 409) throw new Error("This PC is not set up yet. Open My devices.");
        if (!response.ok) throw new Error("The agent could not use the TPM: " + (data.detail || data.error));
        return data;
    }

    // -- proofs -----------------------------------------------------------

    async function deriveSecret(password, saltHex, iterations) {
        const material = await crypto.subtle.importKey(
            "raw", new TextEncoder().encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
        const salt = new Uint8Array(saltHex.match(/../g).map((pair) => parseInt(pair, 16)));
        const bits = await crypto.subtle.deriveBits(
            { name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: Math.max(iterations, MIN_ITERATIONS) },
            material, 256);
        const hex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
        return BigInt("0x" + hex) % SNARK_FIELD;
    }

    async function answer(issued, password) {
        // fails fast if the agent is missing
        const quote = await measure("agent_quote_ms", () => agentQuote(issued));
        const secret = await measure("kdf_ms", () => deriveSecret(password, issued.salt, issued.kdf_iterations));
        const result = await measure("prove_ms", () => window.snarkjs.groth16.fullProve(
            { X: secret.toString(), challenge: issued.binding_field },
            circuitUrl("auth.wasm"), circuitUrl("auth.zkey")));
        return {
            challenge_id: issued.challenge_id,
            proof: result.proof,
            public_signals: result.publicSignals,
            quote: quote,
        };
    }

    // -- page helpers -----------------------------------------------------

    const byId = (id) => document.getElementById(id);

    function show(id, visible) {
        byId(id).style.display = visible ? "" : "none";
    }

    function say(text, kind) {
        const box = byId("chaotic-message");
        box.textContent = text || "";
        box.className = text ? "alert alert-" + (kind || "info") : "";
    }

    /* Run a button action once at a time, reporting failures on the page. */
    async function busy(button, working, action) {
        const label = button.textContent;
        button.disabled = true;
        button.textContent = working;
        say("");
        try {
            await action();
        } catch (error) {
            say(error.message, "danger");
        } finally {
            button.disabled = false;
            button.textContent = label;
        }
    }

    // -- sign-in page -----------------------------------------------------

    /* Frappe sends people to /login?redirect-to=/app/...; follow it only inside this site. */
    function safeTarget(fallback) {
        const wanted = new URLSearchParams(window.location.search).get("redirect-to");
        return wanted && /^\/(?![\/\\])/.test(wanted) ? wanted : fallback;
    }

    function rememberedEmail(value) {
        try {
            if (value === undefined) return window.localStorage.getItem(EMAIL_KEY) || "";
            window.localStorage.setItem(EMAIL_KEY, value);
        } catch (error) {
            /* storage blocked: the page still works, it just forgets the email */
        }
        return "";
    }

    function initLogin() {
        const emailBox = byId("chaotic-email");
        const remembered = rememberedEmail();
        if (remembered && !emailBox.value) {
            emailBox.value = remembered;
            byId("chaotic-password").focus && byId("chaotic-password").focus();
        }
        byId("chaotic-login-form").addEventListener("submit", (event) => {
            event.preventDefault();
            busy(byId("chaotic-login-button"), "Signing in…", async () => {
                const email = emailBox.value.trim();
                const password = byId("chaotic-password").value;
                timing = DEBUG ? {} : null;
                const started = DEBUG ? performance.now() : 0;
                const issued = succeed(await measure("challenge_call_ms",
                    () => call("login_challenge", { email: email })));
                const body = await answer(issued, password);
                const result = succeed(await measure("login_call_ms", () => call("login", body)));
                if (timing) {
                    timing.total_ms = Math.round(performance.now() - started);
                    saveTiming();
                }
                rememberedEmail(email);
                window.location.replace(safeTarget(result.redirect));
            });
        });
    }

    // -- My devices page --------------------------------------------------

    function initDevices() {
        const linkToken = new URLSearchParams(window.location.hash.slice(1)).get("token");
        let session = sessionStorage.getItem(SESSION_KEY);
        if (linkToken) {
            history.replaceState(null, "", window.location.pathname);
        }

        function view(name) {
            for (const id of ["chaotic-request", "chaotic-confirm", "chaotic-manage"]) {
                show(id, id === name);
            }
        }

        function endSession() {
            sessionStorage.removeItem(SESSION_KEY);
            session = null;
            view("chaotic-request");
        }

        let watcher = null;

        async function showAgent() {
            const status = await agentStatus();
            show("chaotic-agent-ok", !!status);
            show("chaotic-agent-missing", !status);
            if (status && watcher) {
                clearInterval(watcher);
                watcher = null;
            }
            if (!status && !watcher) {
                // The page notices the install by itself; no button to press.
                watcher = setInterval(showAgent, 3000);
            }
            if (!status) {
                byId("chaotic-install-command").textContent =
                    "powershell -ExecutionPolicy Bypass -File .\\install.ps1 -Origin " + window.location.origin;
                for (const [file, id] of [["chaotic-agent-setup.exe", "chaotic-agent-hash"],
                                          ["chaotic-agent.zip", "chaotic-zip-hash"]]) {
                    const checksum = await fetch(ASSETS + "agent/" + file + ".sha256", { cache: "no-store" });
                    byId(id).textContent = checksum.ok ? (await checksum.text()).split(" ")[0] : "";
                }
            }
        }

        function deviceRow(device) {
            const row = document.createElement("li");
            row.className = "list-group-item d-flex justify-content-between align-items-center";
            const text = document.createElement("div");
            const name = document.createElement("strong");
            name.textContent = device.label;                // never as HTML
            const detail = document.createElement("div");
            detail.className = "text-muted small";
            const used = device.last_seen ? "last sign-in " + new Date(device.last_seen).toLocaleString()
                : "never used to sign in";
            detail.textContent = (device.status === "active" ? "Active" : "Revoked") + " · " + used +
                " · " + device.device_id.slice(0, 8);
            text.append(name, detail);
            row.append(text);

            if (device.status === "active") {
                const button = document.createElement("button");
                button.className = "btn btn-sm btn-danger";
                button.textContent = "Revoke";
                button.addEventListener("click", () => {
                    if (!window.confirm("Stop \"" + device.label + "\" from signing in?")) return;
                    busy(button, "Revoking…", async () => {
                        succeed(await call("device_revoke", { session: session, device_id: device.device_id }));
                        await loadDevices();
                        say("Device revoked.", "success");
                    });
                });
                row.append(button);
            }
            return row;
        }

        async function loadDevices() {
            const result = succeed(await call("device_list", { session: session }));
            const list = byId("chaotic-devices");
            list.replaceChildren(...result.devices.map(deviceRow));
            show("chaotic-no-devices", result.devices.length === 0);
        }

        async function openManage() {
            view("chaotic-manage");
            await showAgent();
            await loadDevices();
        }

        async function submit(purpose) {
            const password = byId("chaotic-new-password").value;
            const repeat = byId("chaotic-repeat-password").value;
            const label = byId("chaotic-label").value.trim();
            if (!password) throw new Error("Enter your Chaotic password.");

            const issued = succeed(await call("device_challenge", { session: session, purpose: purpose }));
            if (purpose === "reset" || !issued.registered) {
                if (password.length < MIN_PASSWORD) {
                    throw new Error("Choose a password of at least " + MIN_PASSWORD + " characters.");
                }
                if (password !== repeat) {
                    throw new Error("You are choosing a new password: type it again in the second box.");
                }
            }
            const body = await answer(issued, password);
            succeed(await call("device_submit",
                Object.assign({ session: session, purpose: purpose, label: label }, body)));
            byId("chaotic-new-password").value = "";
            byId("chaotic-repeat-password").value = "";
            await loadDevices();
            say(purpose === "reset" ? "Password reset. Only this PC can sign in now."
                : "This PC is set up. You can sign in with it.", "success");
        }

        byId("chaotic-request-form").addEventListener("submit", (event) => {
            event.preventDefault();
            busy(byId("chaotic-request-button"), "Sending…", async () => {
                const result = await call("request_device_link", { email: byId("chaotic-link-email").value.trim() });
                say(result.message, "success");
            });
        });
        byId("chaotic-confirm-button").addEventListener("click", () => {
            busy(byId("chaotic-confirm-button"), "Opening…", async () => {
                const result = await call("confirm_device_link", { token: linkToken });
                session = result.session;
                sessionStorage.setItem(SESSION_KEY, session);
                byId("chaotic-user").textContent = result.user;
                sessionStorage.setItem(SESSION_KEY + "_user", result.user);
                await openManage();
            });
        });
        byId("chaotic-enroll-form").addEventListener("submit", (event) => {
            event.preventDefault();
            busy(byId("chaotic-enroll-button"), "Setting up…", () => submit("enroll"));
        });
        byId("chaotic-reset-button").addEventListener("click", () => {
            if (!window.confirm("Reset your password and revoke every other PC?")) return;
            busy(byId("chaotic-reset-button"), "Resetting…", () => submit("reset"));
        });
        byId("chaotic-recheck").addEventListener("click", showAgent);
        byId("chaotic-finish").addEventListener("click", endSession);

        if (linkToken) {
            view("chaotic-confirm");
        } else if (session) {
            byId("chaotic-user").textContent = sessionStorage.getItem(SESSION_KEY + "_user") || "";
            openManage().catch((error) => {
                endSession();
                say(error.message, "danger");
            });
        } else {
            view("chaotic-request");
        }
    }

    /* Show/hide buttons next to password boxes. */
    function initReveal() {
        for (const [inputId, buttonId] of [
            ["chaotic-password", "chaotic-reveal-password"],
            ["chaotic-new-password", "chaotic-reveal-new"],
            ["chaotic-repeat-password", "chaotic-reveal-repeat"],
        ]) {
            const input = byId(inputId), button = byId(buttonId);
            if (!input || !button) continue;
            button.addEventListener("click", () => {
                const hidden = input.type === "password";
                input.type = hidden ? "text" : "password";
                button.textContent = hidden ? "Hide" : "Show";
            });
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        initReveal();
        if (byId("chaotic-login-form")) initLogin();
        if (byId("chaotic-request-form")) initDevices();
    });
})();
