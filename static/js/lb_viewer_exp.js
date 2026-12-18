let currentDetailText = "";
let currentDetailTitle = "detail_lb";
let currentDetailIndex = "";

function escapeHtml(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function formatDetailTitle(baseTitle, index, vendor = "") {
    const numPart = index ? ` #${index}` : "";
    const vendorPart = vendor ? ` (${vendor})` : "";
    return `${baseTitle}${numPart}${vendorPart}`;
}

function renderDetailData(data) {
    const container = document.getElementById("detail-lb-content");
    const titleEl = document.getElementById("detail-lb-title");
    if (!container) return;

    if (!data) {
        container.innerHTML = `<p class="placeholder-text">Нет данных для отображения.</p>`;
        currentDetailText = "";
        return;
    }

    if (typeof data === "string") {
        currentDetailText = data;
        if (titleEl) {
            titleEl.textContent = formatDetailTitle("🔍 Detail LB Viewer", currentDetailIndex);
        }
        container.innerHTML = `<pre class="detail-lb-pre">${escapeHtml(data)}</pre>`;
        return;
    }

    const virtName = data.virt_name || data.dname || "Detail LB";
    const vendor = data.vendor || "";
    currentDetailTitle = virtName.replace(/[^\w.-]+/g, "_") || "detail_lb";
    if (titleEl) {
        titleEl.textContent = formatDetailTitle(
            `🔍 Detail LB Viewer — ${virtName}`,
            currentDetailIndex,
            vendor
        );
    }

    const auxLabel = (
        data.aux_ip_label || (vendor.toLowerCase().includes("citrix") ? "snip" : "pip")
    ).toLowerCase();
    const auxIp = data.aux_ip || data.vip_snip || data.vip_pip || "";
    const vipText = data.vip ? (auxIp ? `${data.vip} (${auxLabel}: ${auxIp})` : data.vip) : "-";

    const summaryRows = [
        ["VIP", vipText],
        ["Протокол", data.protocol || "-"],
        ["Метрика / Алгоритм", data.metric || "-"],
        ["Healthcheck", data.healthcheck || "-"],
    ];

    if (data.cert_policy) {
        summaryRows.push(["Политика сертификата", data.cert_policy]);
    }
    if (data.persistence_type || data.persistence_timeout) {
        const persistVal = data.persistence_timeout
            ? `${data.persistence_type || "-"} (timeout: ${data.persistence_timeout})`
            : data.persistence_type;
        summaryRows.push(["Persistence", persistVal]);
    }

    const rips = Array.isArray(data.rips) ? data.rips : [];
    const plainLines = [`virt: ${virtName}`, `vip: ${vipText}`];
    if (data.protocol) plainLines.push(`protocol: ${data.protocol}`);
    if (data.metric) plainLines.push(`metric: ${data.metric}`);
    if (data.healthcheck) plainLines.push(`healthcheck: ${data.healthcheck}`);
    if (data.cert_policy) plainLines.push(`cert_policy: ${data.cert_policy}`);
    if (data.persistence_type) plainLines.push(`persistence: ${data.persistence_type}`);
    if (data.persistence_timeout) plainLines.push(`persistence_timeout: ${data.persistence_timeout}`);

    const summaryHtml = summaryRows
        .map(
            ([k, v]) => `
            <div class="detail-lb-kv-row">
                <span class="detail-lb-kv-key">${escapeHtml(k)}</span>
                <span class="detail-lb-kv-val">${escapeHtml(v)}</span>
            </div>`
        )
        .join("");

    const ripsHtml = rips.length
        ? rips
              .map((r, idx) => {
                  const ip = r.ip || "-";
                  const portStr = r.port ? `:${r.port}` : "";
                  const hcStr = r.healthcheck ? `hc: ${r.healthcheck}` : "hc: -";
                  const isOff = r.enabled === false;
                  const offBadge = isOff ? ` <span class="detail-lb-off">| OFF</span>` : "";

                  plainLines.push(
                      `rip ${idx + 1}: ${ip}${portStr} | ${hcStr}${isOff ? " | OFF" : ""}`
                  );

                  return `
                  <div class="detail-lb-kv-row">
                      <span class="detail-lb-kv-key">rip ${idx + 1}: ${escapeHtml(ip)}${escapeHtml(portStr)}${offBadge}</span>
                      <span class="detail-lb-kv-val">${escapeHtml(hcStr)}</span>
                  </div>`;
              })
              .join("")
        : `<p class="placeholder-text">Реальные серверы не найдены.</p>`;

    currentDetailText = plainLines.join("\n");

    container.innerHTML = `
        <div class="detail-lb-grid">
            <div class="detail-lb-box">
                <div class="detail-lb-box-title">Параметры балансировки</div>
                <div class="detail-lb-kv-list">${summaryHtml}</div>
            </div>
            <div class="detail-lb-box">
                <div class="detail-lb-box-title">Реальные серверы (RIP) и Healthcheck</div>
                <div class="detail-lb-kv-list">${ripsHtml}</div>
            </div>
        </div>
    `;
}

function downloadDetailResult() {
    if (!currentDetailText) return;
    const blob = new Blob([currentDetailText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${currentDetailTitle}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function openDetailHelp() {
    alert(
        "Detail LB Viewer отображает детальную информацию по выбранной балансировке: VIP/PIP/SNIP, метрику, healthcheck для каждого RIP, а также настройки HTTPS (сертификат и persistence)."
    );
}

window.addEventListener("message", (event) => {
    if (event.data && event.data.type === "LB_DETAIL_DATA") {
        renderDetailData(event.data.payload);
    }
});

document.addEventListener("DOMContentLoaded", async () => {
    const params = new URLSearchParams(window.location.search);
    const device = params.get("device") || "";
    const line = params.get("line") || params.get("index") || "1";
    const ruleIndex = params.get("index") || params.get("line") || "";
    currentDetailIndex = ruleIndex;

    const titleEl = document.getElementById("detail-lb-title");
    if (titleEl && ruleIndex) {
        titleEl.textContent = formatDetailTitle("🔍 Detail LB Viewer", ruleIndex);
    }

    let apiUrl = params.get("api_url") || params.get("url");
    if (!apiUrl) {
        if (!device) {
            renderDetailData("Не указан параметр device в URL (ожидается ?device=...&line=...).");
            return;
        }

        const query = new URLSearchParams({ device, line });
        if (params.get("index")) query.set("index", params.get("index"));
        if (params.get("virt")) query.set("virt", params.get("virt"));
        if (params.get("vport")) query.set("vport", params.get("vport"));
        apiUrl = `/api/lb/detail?${query.toString()}`;
    }

    try {
        const resp = await fetch(apiUrl);
        if (!resp.ok) {
            const errText = await resp.text();
            throw new Error(`HTTP ${resp.status}: ${errText}`);
        }
        const contentType = resp.headers.get("content-type") || "";
        const data = contentType.includes("application/json")
            ? await resp.json()
            : await resp.text();
        renderDetailData(data);
    } catch (err) {
        renderDetailData(`Ошибка загрузки деталей: ${err.message}`);
    }
});