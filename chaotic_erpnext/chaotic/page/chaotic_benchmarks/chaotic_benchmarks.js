frappe.pages["chaotic-benchmarks"].on_page_load = function (wrapper) {
	const page = frappe.ui.make_app_page({
		parent: wrapper,
		title: "Auth Benchmarks",
		single_column: true,
	});
	const target = $('<div style="padding: 20px;"></div>').appendTo(page.body);

	// Every figure shown is measured; nothing is assumed.
	// Browser timings are written by chaotic.js on /login into this browser's
	// localStorage (same site), only while timing is switched on here.
	const TIMINGS_KEY = "chaotic_timings";
	const DEBUG_KEY = "chaotic_debug";
	const PHASES = [
		["challenge_call_ms", "Ask the site for a challenge"],
		["agent_quote_ms", "PC agent: your Yes click plus the TPM quote"],
		["confirm_ms", "Of that, waiting for your Yes click"],
		["kdf_ms", "Password key derivation (PBKDF2)"],
		["prove_ms", "Proof generation (WASM)"],
		["login_call_ms", "Send the answer; site and authority check it"],
		["total_ms", "Whole sign-in"],
	];

	function timings() {
		try {
			return JSON.parse(localStorage.getItem(TIMINGS_KEY) || "[]");
		} catch (error) {
			return [];
		}
	}

	function timingOn() {
		return localStorage.getItem(DEBUG_KEY) === "1";
	}

	// Nearest-rank percentile, the same rule as scripts/bench_stats.py.
	function percentile(values, fraction) {
		const sorted = values.slice().sort((a, b) => a - b);
		const rank = Math.max(1, Math.ceil(fraction * sorted.length));
		return sorted[rank - 1];
	}

	// A sign-in is "cold" if either circuit file had to be downloaded.
	function isCold(run) {
		return [run.zkey, run.wasm].some((file) => file && !file.from_cache);
	}

	function table(box, headers, rows) {
		const tableEl = $('<table class="table table-bordered" style="max-width: 760px;"></table>').appendTo(box);
		if (headers) {
			const head = $("<tr></tr>").appendTo($("<thead></thead>").appendTo(tableEl));
			headers.forEach((text) => $("<th></th>").text(text).appendTo(head));
		}
		const body = $("<tbody></tbody>").appendTo(tableEl);
		rows.forEach((cells) => {
			const row = $("<tr></tr>").appendTo(body);
			cells.forEach((value) =>
				$("<td></td>").text(value === null || value === undefined ? "no data yet" : value).appendTo(row)
			);
		});
	}

	function section(title, note) {
		const box = $('<div style="margin-bottom: 28px;"></div>').appendTo(target);
		$("<h5></h5>").text(title).appendTo(box);
		if (note) $('<p class="text-muted small"></p>').text(note).appendTo(box);
		return box;
	}

	function summaryRows(runs) {
		return PHASES.map(([key, label]) => {
			const values = runs.map((run) => run[key]).filter((value) => typeof value === "number");
			if (!values.length) return [label, 0, "-", "-", "-", "-"];
			return [
				label,
				values.length,
				percentile(values, 0.5),
				percentile(values, 0.95),
				Math.min(...values),
				Math.max(...values),
			];
		});
	}

	function download(runs) {
		const blob = new Blob([JSON.stringify(runs, null, 1)], { type: "application/json" });
		const link = document.createElement("a");
		link.href = URL.createObjectURL(blob);
		link.download = "chaotic-browser-timings-" + new Date().toISOString().slice(0, 19).replace(/:/g, "") + ".json";
		link.click();
		URL.revokeObjectURL(link.href);
	}

	function renderBrowser(authorityMs) {
		const runs = timings();
		const box = section(
			"Sign-in timing in this browser",
			"Switch timing on, then sign out and sign in on /login with this PC (wait at least 5 s " +
				"between sign-ins). Each sign-in is recorded here, in this browser only; nothing is sent anywhere."
		);

		const controls = $('<div style="margin-bottom: 12px; display: flex; gap: 8px; flex-wrap: wrap;"></div>').appendTo(box);
		$('<span class="indicator-pill"></span>')
			.addClass(timingOn() ? "green" : "gray")
			.text(timingOn() ? "Timing is on" : "Timing is off")
			.appendTo(controls);
		$('<button class="btn btn-default btn-xs"></button>')
			.text(timingOn() ? "Switch timing off" : "Switch timing on")
			.on("click", () => {
				if (timingOn()) localStorage.removeItem(DEBUG_KEY);
				else localStorage.setItem(DEBUG_KEY, "1");
				refresh();
			})
			.appendTo(controls);
		$('<button class="btn btn-default btn-xs"></button>')
			.text("Download results (JSON)")
			.prop("disabled", !runs.length)
			.on("click", () => download(runs))
			.appendTo(controls);
		$('<button class="btn btn-default btn-xs"></button>')
			.text("Clear results")
			.prop("disabled", !runs.length)
			.on("click", () => {
				frappe.confirm("Delete the " + runs.length + " recorded sign-ins from this browser?", () => {
					localStorage.removeItem(TIMINGS_KEY);
					refresh();
				});
			})
			.appendTo(controls);

		if (!runs.length) {
			$('<p class="text-muted"></p>')
				.text("No sign-ins recorded yet in this browser.")
				.appendTo(box);
			return;
		}

		const headers = ["Step", "Sign-ins", "Median ms", "p95 ms", "Min ms", "Max ms"];
		const cold = runs.filter(isCold);
		const warm = runs.filter((run) => !isCold(run));
		$("<p></p>").text(
			runs.length + " sign-ins recorded: " + warm.length + " with the circuit files already cached, " +
				cold.length + " that downloaded them."
		).appendTo(box);
		$("<h6></h6>").text("Cached circuit files (usual case)").appendTo(box);
		table(box, headers, summaryRows(warm));
		if (cold.length) {
			$("<h6></h6>").text("First visit: circuit files downloaded").appendTo(box);
			table(box, headers, summaryRows(cold));
		}

		const sizes = runs.map((run) => run.zkey && run.zkey.bytes).filter(Boolean);
		const wasmSizes = runs.map((run) => run.wasm && run.wasm.bytes).filter(Boolean);
		const logins = runs.map((run) => run.login_call_ms).filter((value) => typeof value === "number");
		const facts = [];
		if (sizes.length) facts.push(["auth.zkey size (KB)", Math.round(Math.max(...sizes) / 1024)]);
		if (wasmSizes.length) facts.push(["auth.wasm size (KB)", Math.round(Math.max(...wasmSizes) / 1024)]);
		if (logins.length && typeof authorityMs === "number") {
			const median = percentile(logins, 0.5);
			facts.push(["Authority's own check time, average (ms)", Math.round(authorityMs)]);
			facts.push(["Network, ngrok and Frappe overhead on the answer, median (ms)", Math.round(median - authorityMs)]);
		}
		if (facts.length) {
			$("<h6></h6>").text("Derived figures").appendTo(box);
			table(box, null, facts);
		}

		$("<h6></h6>").text("Every recorded sign-in").appendTo(box);
		table(
			box,
			["When", "Circuit files"].concat(PHASES.map(([key]) => key.replace(/_ms$/, ""))),
			runs
				.slice()
				.reverse()
				.map((run) =>
					[frappe.datetime.str_to_user(run.at ? run.at.slice(0, 19).replace("T", " ") : ""), isCold(run) ? "downloaded" : "cached"].concat(
						PHASES.map(([key]) => run[key])
					)
				)
		);
	}

	// PCs whose start-up state changed. Each was put on hold at a refused sign-in,
	// and its user and the System Managers were emailed.
	const PCR_MEANING = {
		0: "firmware code",
		1: "firmware settings",
		2: "add-on firmware",
		3: "add-on firmware settings",
		7: "Secure Boot",
	};

	async function renderHeld() {
		let devices = [];
		try {
			devices = ((await frappe.call({ method: "chaotic_erpnext.api.get_held_devices" })).message || {}).devices || [];
		} catch (error) {
			return;
		}
		const box = section(
			"PCs on hold",
			"A PC is put on hold when its start-up state no longer matches the one recorded at set-up. " +
				"Release it only after the user confirms the PC was updated on purpose; the user must then set it up again."
		);
		if (!devices.length) {
			$('<p class="text-muted"></p>').text("No PC is on hold.").appendTo(box);
			return;
		}
		const tableEl = $('<table class="table table-bordered" style="max-width: 980px;"></table>').appendTo(box);
		const head = $("<tr></tr>").appendTo($("<thead></thead>").appendTo(tableEl));
		["User", "PC", "Changed", "On hold since", ""].forEach((text) => $("<th></th>").text(text).appendTo(head));
		const body = $("<tbody></tbody>").appendTo(tableEl);
		devices.forEach((device) => {
			const row = $("<tr></tr>").appendTo(body);
			const changed = (device.changed_pcrs || [])
				.map((index) => "PCR " + index + " (" + (PCR_MEANING[index] || "other") + ")")
				.join(", ");
			[device.user, device.label, changed, device.held_at ? new Date(device.held_at).toLocaleString() : ""]
				.forEach((value) => $("<td></td>").text(value).appendTo(row));
			const cell = $("<td></td>").appendTo(row);
			$('<button class="btn btn-default btn-xs"></button>')
				.text("Release")
				.on("click", () => {
					frappe.confirm(
						"Release " + device.label + " of " + device.user + "? Do this only if the user confirms the PC was updated on purpose.",
						async () => {
							const result = (await frappe.call({
								method: "chaotic_erpnext.api.release_device",
								args: { user: device.user, device_id: device.device_id },
							})).message || {};
							frappe.show_alert({ message: result.success ? "Released" : "Could not release: " + result.error, indicator: result.success ? "green" : "red" });
							refresh();
						}
					);
				})
				.appendTo(cell);
		});
	}

	async function refresh() {
		target.empty();
		let status = {};
		let stats = {};
		try {
			const [health, benchmarks] = await Promise.all([
				frappe.call({ method: "chaotic_erpnext.api.get_chaotic_health" }),
				frappe.call({ method: "chaotic_erpnext.api.get_chaotic_benchmarks" }),
			]);
			status = health.message || {};
			stats = (benchmarks.message || {}).stats || {};
		} catch (error) {
			/* shown below as unreachable; browser timings still work */
		}

		if (status.status === "healthy") await renderHeld();
		renderBrowser(stats.average_login_ms);

		if (status.status !== "healthy") {
			$('<p class="text-danger"></p>').text("The authority is not reachable, so its figures are not shown.").appendTo(target);
			return;
		}
		table(section("Authority"), null, [
			["Verification key present", status.verification_key_present ? "yes" : "no"],
			["Registered accounts", status.accounts],
			["Active devices", status.active_devices],
			["Devices on hold", status.held_devices],
		]);
		table(section("Sign-ins checked by the authority"), null, [
			["Successful", stats.successful_logins],
			["Failed", stats.failed_logins],
			["Average server verification time (ms)", stats.average_login_ms],
		]);
		const reasons = Object.entries(stats.rejections_by_reason || {});
		if (reasons.length) {
			table(section("Rejected requests by reason"), null, reasons);
		}
	}

	page.set_primary_action("Refresh", refresh);
	refresh();
};
