const MIN_WIDTH = 600;
const MIN_HEIGHT = 680;

let detailWindow = null;

function escapeAttr(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/"/g, "&quot;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
}

window.addEventListener("resize", () => {
    if (window.outerWidth < MIN_WIDTH || window.outerHeight < MIN_HEIGHT) {
        window.resizeTo(
            Math.max(window.outerWidth, MIN_WIDTH),
            Math.max(window.outerHeight, MIN_HEIGHT)
        );
    }
});

function clearLBField(id) {
    const field = document.getElementById(id);
    if (field) field.value = "";
}

// Защита от вставки "device:..." в поле устройства
document.addEventListener("input", (event) => {
    if (event.target?.id === "lb-device" && event.target.value.includes(":")) {
        event.target.value = event.target.value.split(":")[0].trim();
    }
});

function clearAllLBFields() {
    clearLBField("lb-device");
    clearLBField("lb-query");

    const resultsContent = document.getElementById("lb-results-content");
    if (resultsContent) {
        resultsContent.innerHTML = '<p class="placeholder-text">Результаты поиска появятся здесь...</p>';
    }
}

function downloadResult() {
    const deviceVal = document.getElementById("lb-device")?.value.trim() || "";
    const queryVal = document.getElementById("lb-query")?.value.trim() || "any";

    const resultsContent = document.getElementById("lb-results-content");
    const outputText = (resultsContent?.innerText || resultsContent?.textContent || "").trim();

    if (!outputText || outputText.includes("Результаты поиска появятся здесь")) {
        setTimeout(() => alert("Нет данных для сохранения!"), 30);
        return;
    }

    const fileContent = [
        "---LB Viewer---",
        "Ввод:",
        `Устройство: ${deviceVal}`,
        `Запрос: ${queryVal}`,
        "",
        "Вывод:",
        outputText,
        "",
    ].join("\n");

    try {
        const blob = new Blob([fileContent], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        const timestamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");

        a.href = url;
        a.download = `lb_search_result_${timestamp}.txt`;
        document.body.appendChild(a);
        a.click();

        setTimeout(() => {
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }, 100);
    } catch (err) {
        console.error("Ошибка при скачивании файла:", err);
    }
}

function renderError(container, message) {
    container.innerHTML = `<div style="color: #ef4444; font-weight: 600; padding: 15px;">${escapeAttr(message)}</div>`;
}

async function performLBSearch() {
    const resultsContent = document.getElementById("lb-results-content");
    if (!resultsContent) return;

    const device = document.getElementById("lb-device")?.value.trim() || "";
    const group = document.getElementById("lb-query")?.value.trim() || "";

    if (!device) {
        renderError(resultsContent, "Ошибка: Укажите имя устройства!");
        return;
    }

    resultsContent.innerHTML = '<div class="placeholder-text">Выполняется поиск политик LB...</div>';

    try {
        const response = await fetch("/api/lb/search", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ device, group }),
        });

        const data = await response.json();
        if (!response.ok) {
            renderError(resultsContent, `Ошибка: ${data.detail || "Произошла ошибка при поиске."}`);
            return;
        }

        const rules = Array.isArray(data.rules) ? data.rules : [];
        if (rules.length === 0) {
            resultsContent.innerHTML = "<div><i>Трансляций не найдено.</i></div>";
            return;
        }

        const virtTotals = new Map();
        for (const rule of rules) {
            const name = (rule.virt_name || rule.raw?.virt_name || "").trim();
            if (name) virtTotals.set(name, (virtTotals.get(name) || 0) + 1);
        }

        const virtSeen = new Map();
        const fragment = document.createDocumentFragment();

        const tableContainer = document.createElement("div");
        tableContainer.className = "lb-table-container";

        const counterHeader = document.createElement("div");
        counterHeader.style.cssText = "padding: 8px 12px; font-weight: 600; color: #475569; font-size: 13px; border-bottom: 1px solid #e2e8f0;";
        counterHeader.textContent = `Найдено балансировок: ${data.total_found ?? rules.length}`;
        tableContainer.appendChild(counterHeader);

        rules.forEach((rule, index) => {
            const ruleRow = document.createElement("div");
            ruleRow.className = "lb-rule-item";
            ruleRow.style.cssText = "padding: 12px; border-bottom: 1px solid #f1f5f9; display: flex; flex-direction: column; gap: 6px;";

            const rawVirtName = (rule.virt_name || rule.raw?.virt_name || "").trim();
            const portMatch = (rule.raw_line || "").match(/vip port:\s*[^/\s]+\/(\S+)/i);
            const rawVport = rule.raw?.vport ?? portMatch?.[1] ?? "";
            const vport = String(rawVport).trim();

            let displayVirtName = rawVirtName || "?";
            if (rawVirtName && (virtTotals.get(rawVirtName) || 0) > 1) {
                const nextCount = (virtSeen.get(rawVirtName) || 0) + 1;
                virtSeen.set(rawVirtName, nextCount);
                displayVirtName = `${rawVirtName} (${nextCount})`;
            }

            const metaInfo = document.createElement("div");
            metaInfo.style.cssText = "display: flex; justify-content: space-between; font-size: 12px; color: #64748b;";
            metaInfo.innerHTML = `
                <span>
                    <a href="javascript:void(0);"
                       class="rule-detail-link"
                       data-rule-index="${index + 1}"
                       data-line="${escapeAttr(rule.line_number)}"
                       data-virt="${escapeAttr(rawVirtName)}"
                       data-vport="${escapeAttr(vport)}"
                       style="color: #2563eb; text-decoration: underline; font-weight: bold;">#${index + 1}</a>
                    | Тип: <span style="color: #0284c7; font-weight: 600;">${escapeAttr(rule.lb_type)}</span>
                </span>
                <span>Name/Domain: <b>${escapeAttr(displayVirtName)}</b></span>
            `;

            const preElement = document.createElement("pre");
            preElement.className = "lb-raw-code";
            preElement.style.cssText = "background: #f8fafc; padding: 8px 10px; border-radius: 6px; font-family: monospace; font-size: 13px; color: #0f172a; margin: 0; white-space: pre-wrap; border: 1px solid #e2e8f0;";
            preElement.textContent = rule.raw_line;

            ruleRow.append(metaInfo, preElement);
            tableContainer.appendChild(ruleRow);
        });

        fragment.appendChild(tableContainer);
        resultsContent.replaceChildren(fragment);
    } catch (error) {
        renderError(resultsContent, "Ошибка: Не удалось связаться с сервером.");
        console.error("Ошибка LB Fetch:", error);
    }
}

function openHelp() {
    const width = 1200;
    const height = 850;
    const left = window.screen.width / 2 - width / 2;
    const top = window.screen.height / 2 - height / 2;

    window.open(
        "/help#block-2",
        `HelpViewerWindow_${Date.now()}`,
        `width=${width},height=${height},left=${left},top=${top},resizable=yes,status=no,location=no,toolbar=no,menubar=no,scrollbars=no`
    );
}

document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        performLBSearch();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        downloadResult();
    } else if (e.key === "F1") {
        e.preventDefault();
        openHelp();
    }
});

window.addEventListener("beforeunload", () => {
    if (detailWindow && !detailWindow.closed) {
        detailWindow.close();
    }
});

const resultsContentEl = document.getElementById("lb-results-content");
resultsContentEl?.addEventListener("click", (event) => {
    const link = event.target.closest(".rule-detail-link");
    if (!link) return;

    event.preventDefault();

    const ruleIndex = link.getAttribute("data-rule-index") || "1";
    const rawLine = link.getAttribute("data-line");
    const lineNum = rawLine && rawLine !== "undefined" && rawLine !== "null" ? rawLine : ruleIndex;
    const virtName = (link.getAttribute("data-virt") || "").trim();
    const vport = (link.getAttribute("data-vport") || "").trim();
    const deviceName = document.getElementById("lb-device")?.value.trim() || "";

    const qs = new URLSearchParams({
        device: deviceName,
        line: String(lineNum),
        index: String(ruleIndex),
    });
    if (virtName && virtName !== "?") qs.set("virt", virtName);
    if (vport && vport !== "-") qs.set("vport", vport);

    const width = 1000;
    const height = 750;
    const left = Math.round(window.screen.width / 2 - width / 2);
    const top = Math.round(window.screen.height / 2 - height / 2);

    detailWindow = window.open(
        `/api/lb/lb_viewer_exp.html?${qs.toString()}`,
        "LbNatExpViewerWindow",
        `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes,status=no,toolbar=no,menubar=no`
    );
    detailWindow?.focus();
});