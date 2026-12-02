frappe.pages["chaotic-benchmarks"].on_page_load = function (wrapper) {
	const page = frappe.ui.make_app_page({
		parent: wrapper,
		title: "Auth Benchmarks",
		single_column: true,
	});
	const target = $('<div style="padding: 20px;"></div>').appendTo(page.body);

	// Every figure shown is measured by the authority; nothing is assumed.
	function table(title, rows) {
		const box = $('<div style="margin-bottom: 24px;"></div>').appendTo(target);
		$("<h5></h5>").text(title).appendTo(box);
		const body = $('<table class="table table-bordered" style="max-width: 520px;"><tbody></tbody></table>')
			.appendTo(box)
			.find("tbody");
		rows.forEach(([label, value]) => {
			const row = $("<tr></tr>").appendTo(body);
			$("<td></td>").text(label).appendTo(row);
			$("<td></td>").text(value === null || value === undefined ? "no data yet" : value).appendTo(row);
		});
	}

	async function refresh() {
		const [health, benchmarks] = await Promise.all([
			frappe.call({ method: "chaotic_erpnext.api.get_chaotic_health" }),
			frappe.call({ method: "chaotic_erpnext.api.get_chaotic_benchmarks" }),
		]);
		target.empty();

		const status = health.message || {};
		if (status.status !== "healthy") {
			$('<p class="text-danger"></p>').text("The authority is not reachable.").appendTo(target);
			return;
		}
		table("Authority", [
			["Verification key present", status.verification_key_present ? "yes" : "no"],
			["Registered accounts", status.accounts],
			["Active devices", status.active_devices],
		]);

		const stats = (benchmarks.message || {}).stats || {};
		table("Sign-ins", [
			["Successful", stats.successful_logins],
			["Failed", stats.failed_logins],
			["Average server verification time (ms)", stats.average_login_ms],
		]);
		const reasons = Object.entries(stats.rejections_by_reason || {});
		if (reasons.length) {
			table("Rejected requests by reason", reasons);
		}
	}

	page.set_primary_action("Refresh", refresh);
	refresh();
};
