/*
 * Chaotic sign-in and device management.
 *
 * The password never leaves this page. It is first disguised (blinded) and the
 * sign-in service mixes in its secret key without seeing it (RFC 9497 OPRF,
 * js/oprf.min.js); the page removes the disguise and stretches the result with
 * PBKDF2. Only a Groth16 proof about that is sent. The local agent signs the
 * same challenge, with this PC's boot measurements, using a TPM key that needs
 * the PC's PIN; the agent asks for the PIN in its own window, never this page.
 */
(function () {
    "use strict";

    const SNARK_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const MIN_ITERATIONS = 600000;
    const KDF_SCHEME = "oprf-p256-pbkdf2";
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
        pcr_mismatch: "Warning: this PC's start-up state has changed since it was set up. That is " +
            "normal after a firmware (BIOS) or Secure Boot update, but it can also mean someone has " +
            "tampered with the PC. If you did not just update it, stop and contact IT. The PC is now " +
            "on hold: you and your administrator have been emailed, and an administrator must " +
            "release it before it can be set up again.",
        device_on_hold: "This PC is on hold because its start-up state changed. An administrator " +
            "must release it before it can sign in or be set up again.",
        set_up_again: "An administrator has released this PC. Open My devices and set it up again.",
        agent_update_needed: "This PC's agent is out of date and signs without a PIN. Open My devices, " +
            "install the new agent, then set up this PC again.",
        set_up_again_needed: "Sign-in has been made stronger, so everyone must set up once more. " +
            "Open My devices, choose \"I forgot my password\" and set your password again.",
        challenge_expired: "That took too long. Please try again.",
        rate_limited: "Too many attempts. Wait a minute and try again.",
        unavailable: "The sign-in service is not reachable right now.",
        not_found: "That device was not found.",
    };

    const STATUS_TEXT = {
        active: "Active",
        revoked: "Revoked",
        held: "On hold: start-up state changed, waiting for an administrator",
        released: "Released by an administrator: set it up again",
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
        if (response.status === 403 && data.error === "declined") {
            throw new Error("You cancelled on this PC, or did not enter the PIN in time. Try again.");
        }
        if (response.status === 403 && data.error === "wrong_pin") {
            throw new Error("Wrong PIN. If you forgot it, open My devices and choose \"I forgot my password\": " +
                "you will choose a new password and a new PIN.");
        }
        if (response.status === 423) {
            throw new Error(data.error === "tpm_locked"
                ? "This PC's security chip has locked after too many wrong PINs. It unlocks by itself " +
                  "over time (Windows allows one more try about every two hours). Contact IT if you need it sooner."
                : "Too many wrong PINs. Wait 10 minutes and try again.");
        }
        if (response.status === 429) {
            throw new Error("This PC is already asking for your PIN. Answer that window first.");
        }
        if (response.status === 409) throw new Error("This PC is not set up yet. Open My devices.");
        if (!response.ok) throw new Error("The agent could not use the TPM: " + (data.detail || data.error));
        return data;
    }

    // -- proofs -----------------------------------------------------------

    const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    const fromHex = (hex) => new Uint8Array((hex.match(/../g) || []).map((pair) => parseInt(pair, 16)));
    const passwordBytes = (password) => new TextEncoder().encode(password.normalize("NFKC"));

    /* Disguise the password before asking for a challenge: { blind (kept here), blinded (sent) }. */
    function blindPassword(password) {
        if (!window.ChaoticOprf) throw new Error("The page did not load completely. Reload it and try again.");
        return window.ChaoticOprf.blind(passwordBytes(password));
    }

    async function deriveSecret(password, blinded, issued) {
        if (issued.kdf !== KDF_SCHEME) {
            throw new Error("This page is out of date. Reload it and try again.");
        }
        let output;
        try {
            output = window.ChaoticOprf.finalize(passwordBytes(password), blinded.blind, fromHex(issued.evaluated));
        } catch (error) {
            throw new Error("The sign-in service sent an answer this page cannot use. Try again.");
        }
        const material = await crypto.subtle.importKey("raw", output, "PBKDF2", false, ["deriveBits"]);
        const bits = await crypto.subtle.deriveBits(
            { name: "PBKDF2", hash: "SHA-256", salt: fromHex(issued.salt),
              iterations: Math.max(issued.kdf_iterations, MIN_ITERATIONS) },
            material, 256);
        return BigInt("0x" + toHex(new Uint8Array(bits))) % SNARK_FIELD;
    }

    async function answer(issued, password, blinded) {
        // fails fast if the agent is missing
        const quote = await measure("agent_quote_ms", () => agentQuote(issued));
        // agent_quote_ms includes the time spent typing the PIN; record it apart.
        if (timing && quote.confirm_ms !== undefined) timing.confirm_ms = quote.confirm_ms;
        delete quote.confirm_ms;
        const secret = await measure("kdf_ms", () => deriveSecret(password, blinded, issued));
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
                const blinded = blindPassword(password);
                const issued = succeed(await measure("challenge_call_ms",
                    () => call("login_challenge", { email: email, blinded: toHex(blinded.blinded) })));
                const body = await answer(issued, password, blinded);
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
            let status = await agentStatus();
            const outdated = !!status && status.pin !== true;      // agent 1.x: no PIN
            if (outdated) status = null;
            show("chaotic-agent-old", outdated);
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
            detail.textContent = (STATUS_TEXT[device.status] || "Revoked") + " · " + used +
                " · " + device.device_id.slice(0, 8);
            text.append(name, detail);
            row.append(text);

            if (device.status === "active" || device.status === "released") {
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

            const blinded = blindPassword(password);
            const issued = succeed(await call("device_challenge",
                { session: session, purpose: purpose, blinded: toHex(blinded.blinded) }));
            if (purpose === "reset" || !issued.registered) {
                if (password.length < MIN_PASSWORD) {
                    throw new Error("Choose a password of at least " + MIN_PASSWORD + " characters.");
                }
                if (password !== repeat) {
                    throw new Error("You are choosing a new password: type it again in the second box.");
                }
            }
            const body = await answer(issued, password, blinded);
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
