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
        const targetWidth = Math.max(window.outerWidth, MIN_WIDTH);
        const targetHeight = Math.max(window.outerHeight, MIN_HEIGHT);
        window.resizeTo(targetWidth, targetHeight);
    }
});

// Очистка конкретного поля ввода
function clearLBField(id) {
    const field = document.getElementById(id);
    if (field) {
        field.value = "";
    }
}

// Защита от ввода с двоеточием в поле устройства (если пользователь скопировал строку целиком)
document.addEventListener("input", (event) => {
    if (event.target && event.target.id === "lb-device") {
        const value = event.target.value;
        if (value.includes(":")) {
            event.target.value = value.split(":")[0].trim();
        }
    }
});

// Очистить все поля ввода на форме LB
function clearAllLBFields() {
    clearLBField("lb-device");
    clearLBField("lb-query");

    const resultsContent = document.getElementById("lb-results-content");
    if (resultsContent) {
        resultsContent.innerHTML = '<p class="placeholder-text">Результаты поиска появятся здесь...</p>';
    }
}

// Функция сохранения результатов в текстовый файл
function downloadResult() {
    const deviceVal = document.getElementById("lb-device")?.value.trim() || "";
    const queryVal = document.getElementById("lb-query")?.value.trim() || "any";

    const resultsContent = document.getElementById("lb-results-content");
    const outputText = resultsContent ? (resultsContent.innerText || resultsContent.textContent || "").trim() : "";

    if (!outputText || outputText.includes("Результаты поиска появятся здесь")) {
        setTimeout(() => {
            alert("Нет данных для сохранения!");
        }, 30);
        return;
    }

    const inputLines = [`Устройство: ${deviceVal}`, `Запрос: ${queryVal}`].join("\n");
    const fileContent = `---LB Viewer---\nВвод:\n${inputLines}\n\nВывод:\n${outputText}\n`;

    try {
        const blob = new Blob([fileContent], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);

        const a = document.createElement("a");
        a.href = url;

        const timestamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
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

// Основная функция поиска правил LB
async function performLBSearch() {
    const deviceField = document.getElementById("lb-device");
    const queryField = document.getElementById("lb-query");
    const resultsContent = document.getElementById("lb-results-content");

    const device = deviceField ? deviceField.value.trim() : "";
    const group = queryField ? queryField.value.trim() : "";

    if (!device) {
        resultsContent.innerHTML = `
            <div style="color: #ef4444; font-weight: 600; padding: 15px;">
                Ошибка: Укажите имя устройства!
            </div>
        `;
        return;
    }

    resultsContent.innerHTML = '<div class="placeholder-text">Выполняется поиск политик LB...</div>';

    try {
        const response = await fetch("/api/lb/search", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
            body: JSON.stringify({ device, group }),
        });

        const data = await response.json();

        if (!response.ok) {
            resultsContent.innerHTML = `
                <div style="color: #ef4444; font-weight: 600; padding: 15px;">
                    Ошибка: ${data.detail || "Произошла ошибка при поиске."}
                </div>
            `;
            return;
        }

        resultsContent.innerHTML = "";

        if (!data.rules || data.rules.length === 0) {
            resultsContent.innerHTML = "<div><i>Трансляций не найдено.</i></div>";
            return;
        }

        const tableContainer = document.createElement("div");
        tableContainer.className = "lb-table-container";

        const counterHeader = document.createElement("div");
        counterHeader.style.cssText = "padding: 8px 12px; font-weight: 600; color: #475569; font-size: 13px; border-bottom: 1px solid #e2e8f0;";
        counterHeader.textContent = `Найдено балансировок: ${data.total_found}`;
        tableContainer.appendChild(counterHeader);

        const virtOccurrenceMap = new Map();

        data.rules.forEach((rule, index) => {
            const ruleRow = document.createElement("div");
            ruleRow.className = "lb-rule-item";
            ruleRow.style.cssText = "padding: 12px; border-bottom: 1px solid #f1f5f9; display: flex; flex-direction: column; gap: 6px;";

            const rawVirtName = (rule.virt_name || rule.raw?.virt_name || "").trim();
            const portMatch = (rule.raw_line || "").match(/vip port:\s*[^/\s]+\/(\S+)/i);
            const vport = String(rule.raw?.vport ?? (portMatch ? portMatch[1] : "")).trim();

            let displayVirtName = rawVirtName || "?";
            if (rawVirtName) {
                const nextCount = (virtOccurrenceMap.get(rawVirtName) || 0) + 1;
                virtOccurrenceMap.set(rawVirtName, nextCount);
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
            ruleRow.appendChild(metaInfo);

            const preElement = document.createElement("pre");
            preElement.className = "lb-raw-code";
            preElement.style.cssText = "background: #f8fafc; padding: 8px 10px; border-radius: 6px; font-family: monospace; font-size: 13px; color: #0f172a; margin: 0; white-space: pre-wrap; border: 1px solid #e2e8f0;";
            preElement.textContent = rule.raw_line;
            ruleRow.appendChild(preElement);

            tableContainer.appendChild(ruleRow);
        });
        resultsContent.appendChild(tableContainer);
    } catch (error) {
        resultsContent.innerHTML = `
            <div style="color: #ef4444; font-weight: 600; padding: 15px;">
                Ошибка: Не удалось связаться с сервером.
            </div>
        `;
        console.error("Ошибка LB Fetch:", error);
    }
}

// Открытие окна справки
function openHelp() {
    const width = 1200;
    const height = 850;
    const left = window.screen.width / 2 - width / 2;
    const top = window.screen.height / 2 - height / 2;
    const uniqueWindowName = "HelpViewerWindow_" + Date.now();

    window.open(
        "/help#block-2",
        uniqueWindowName,
        `width=${width},height=${height},left=${left},top=${top},resizable=yes,status=no,location=no,toolbar=no,menubar=no,scrollbars=no`
    );
}

// Горячие клавиши (Ctrl+F — поиск, Ctrl+S — сохранить, F1 — справка)
document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        performLBSearch();
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        downloadResult();
    }

    if (e.key === "F1") {
        e.preventDefault();
        openHelp();
    }
});

// Закрываем дочернее окно при закрытии материнской страницы
window.addEventListener("beforeunload", () => {
    if (detailWindow && !detailWindow.closed) {
        detailWindow.close();
    }
});

// Слушаем клики внутри контейнера со списком результатов
const resultsContentEl = document.getElementById("lb-results-content");
if (resultsContentEl) {
    resultsContentEl.addEventListener("click", (event) => {
        const link = event.target.closest(".rule-detail-link");
        if (!link) return;

        event.preventDefault();

        let lineNum = link.getAttribute("data-line");
        const ruleIndex = link.getAttribute("data-rule-index");
        const virtName = (link.getAttribute("data-virt") || "").trim();
        const deviceName = document.getElementById("lb-device")?.value.trim() || "";
        const vport = (link.getAttribute("data-vport") || "").trim();
        if (!lineNum || lineNum === "undefined" || lineNum === "null") {
            lineNum = ruleIndex;
        }

        const qs = new URLSearchParams({
            device: deviceName,
            line: String(lineNum || "1"),
            index: String(ruleIndex || lineNum || "1"),
        });
        if (virtName && virtName !== "?") qs.set("virt", virtName);
        if (vport && vport !== "-") qs.set("vport", vport);

        const url = `/api/lb/lb_viewer_exp.html?${qs.toString()}`;

        const width = 1000;
        const height = 750;
        const left = Math.round(window.screen.width / 2 - width / 2);
        const top = Math.round(window.screen.height / 2 - height / 2);
        const windowName = "LbNatExpViewerWindow";

        detailWindow = window.open(
            url,
            windowName,
            `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes,status=no,toolbar=no,menubar=no`
        );

        if (detailWindow) {
            detailWindow.focus();
        }
    });
}