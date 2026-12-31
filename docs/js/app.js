import { DEMO_CSV } from "./demoData.js";
import { parseBrowserCsv } from "./csvParser.js";
import { runTriage } from "./triage.js";
import { generateStrongPassword, generatePassphrase } from "./generator.js";

const MAX_CSV_BYTES = 10 * 1024 * 1024; // 10 MB guard against accidental giant uploads

// Single in-memory session object (never persisted to storage or cookies)
let state = null;
let progressEl = null;

// Grab elements from docs/index.html
const demoBtn = document.getElementById("demo-btn");
const csvInput = document.getElementById("csv-input");
const breachInput = document.getElementById("breach-input");
const clearBtn = document.getElementById("clear-btn");
const summaryEl = document.getElementById("summary");
const resultsEl = document.getElementById("results");
const statusMsgEl = document.getElementById("status-msg");

// Hide empty output sections on initial load
if (summaryEl) summaryEl.hidden = true;
if (resultsEl) resultsEl.hidden = true;

function setStatus(message, isError = false) {
    if (!statusMsgEl) {
        if (isError) console.error(message);
        return;
    }
    statusMsgEl.textContent = message;
    statusMsgEl.classList.toggle("is-error", isError);
}

// Allow only http: or https: URLs to render as clickable links
function isSafeHttpUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return null;
    try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol === "https:" || parsed.protocol === "http:") {
            return parsed.href;
        }
    } catch {
        // Invalid or unsupported URL — fall back to plain text
    }
    return null;
}

function getTierSlug(tier) {
    if (tier === "Critical") return "critical";
    if (tier === "High") return "high";
    return "low";
}

function defaultPasswordForTier(tier) {
    return generateStrongPassword(tier === "Critical" ? 20 : 18);
}

async function copyText(text, btn, defaultLabel) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        setStatus("Clipboard API unavailable here — select and copy manually.", true);
        return;
    }

    try {
        await navigator.clipboard.writeText(text);
        if (btn) {
            btn.textContent = text === "" ? "Cleared" : "Copied";
            window.setTimeout(() => {
                btn.textContent = defaultLabel;
            }, 1500);
        }
        setStatus(text === "" ? "Clipboard cleared." : "Copied to clipboard.");
    } catch {
        setStatus("Clipboard blocked by browser — copy manually.", true);
    }
}

function updateProgressText() {
    if (!progressEl || !state) return;
    let updated = 0;
    let ignored = 0;
    let pending = 0;

    for (const item of state.queue) {
        if (item.status === "Updated") updated += 1;
        else if (item.status === "Ignored") ignored += 1;
        else pending += 1;
    }

    progressEl.textContent = `Updated: ${updated} | Pending: ${pending} | Ignored: ${ignored}`;
}

function buildMetric(label, value) {
    const box = document.createElement("div");
    box.className = "metric";

    const labelEl = document.createElement("span");
    labelEl.className = "metric-label";
    labelEl.textContent = label;

    const valueEl = document.createElement("strong");
    valueEl.className = "metric-value";
    valueEl.textContent = String(value);

    box.append(labelEl, valueEl);
    return box;
}

function renderSummary() {
    if (!summaryEl || !state) return;
    summaryEl.replaceChildren();

    const heading = document.createElement("h2");
    heading.textContent = "Triage Summary";

    const grid = document.createElement("div");
    grid.className = "metrics-grid";
    grid.append(
        buildMetric("Raw CSV Rows", state.stats.rawRows),
        buildMetric("Unique Accounts", state.stats.uniqueCount),
        buildMetric("Flagged", state.stats.rescueCount),
        buildMetric("Critical", state.stats.critical),
        buildMetric("High", state.stats.high),
        buildMetric("Low", state.stats.low)
    );

    if (state.skippedRows > 0) {
        grid.append(buildMetric("Skipped Rows", state.skippedRows));
    }

    progressEl = document.createElement("p");
    progressEl.className = "summary-progress";
    updateProgressText();

    const actions = document.createElement("div");
    actions.className = "summary-actions";

    const clearClipBtn = document.createElement("button");
    clearClipBtn.type = "button";
    clearClipBtn.className = "btn btn-secondary";
    clearClipBtn.textContent = "Clear Clipboard";
    clearClipBtn.addEventListener("click", () => {
        copyText("", clearClipBtn, "Clear Clipboard");
    });

    actions.append(clearClipBtn);
    summaryEl.append(heading, grid, progressEl, actions);
    summaryEl.hidden = false;
}

function createActionButton(label, className, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = className;
    btn.textContent = label;
    btn.addEventListener("click", onClick);
    return btn;
}

function createCard(item, index) {
    const tierSlug = getTierSlug(item.tier);

    const card = document.createElement("article");
    card.className = `rescue-card tier-${tierSlug}`;

    // Header: index + service name + tier & status badges
    const header = document.createElement("div");
    header.className = "card-header";

    const title = document.createElement("h3");
    title.textContent = `${index + 1}. ${item.serviceName}`;

    const badges = document.createElement("div");
    badges.className = "badge-group";

    const tierBadge = document.createElement("span");
    tierBadge.className = `badge badge-${tierSlug}`;
    tierBadge.textContent = item.tier;

    const statusBadge = document.createElement("span");
    statusBadge.className = "badge badge-status";
    statusBadge.textContent = item.status;

    badges.append(tierBadge, statusBadge);
    header.append(title, badges);

    // Metadata block
    const meta = document.createElement("div");
    meta.className = "card-meta";

    const domainLine = document.createElement("p");
    domainLine.textContent = `Domain: ${item.rootDomain}`;

    const userLine = document.createElement("p");
    userLine.textContent = `Username: ${item.username || "(none)"}`;

    const blastLine = document.createElement("p");
    blastLine.textContent = `Blast Radius: Shared across ${item.sharedAccountCount + 1} accounts`;

    const urlLine = document.createElement("p");
    urlLine.className = "url-line";
    urlLine.append("Change URL: ");

    const safeHref = isSafeHttpUrl(item.actionUrl);
    if (safeHref) {
        const link = document.createElement("a");
        link.href = safeHref;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = safeHref;
        urlLine.append(link);
    } else {
        const plainUrl = document.createElement("span");
        plainUrl.className = "plain-url";
        plainUrl.textContent = item.actionUrl || "(none)";
        urlLine.append(plainUrl);
    }

    meta.append(domainLine, userLine, blastLine, urlLine);

    // Generated replacement password readout
    const passwordBox = document.createElement("div");
    passwordBox.className = "password-box";

    const passwordLabel = document.createElement("span");
    passwordLabel.className = "password-label";
    passwordLabel.textContent = "Suggested password";

    const passwordValue = document.createElement("code");
    passwordValue.className = "password-value";
    passwordValue.textContent = item.suggestedPassword;

    passwordBox.append(passwordLabel, passwordValue);

    // Action buttons
    const actions = document.createElement("div");
    actions.className = "card-actions";

    const copyBtn = createActionButton("Copy", "btn btn-primary", () => {
        copyText(item.suggestedPassword, copyBtn, "Copy");
    });

    const regenBtn = createActionButton("Regenerate", "btn btn-secondary", () => {
        item.suggestedPassword = defaultPasswordForTier(item.tier);
        passwordValue.textContent = item.suggestedPassword;
    });

    const phraseBtn = createActionButton("Passphrase", "btn btn-secondary", () => {
        item.suggestedPassword = generatePassphrase(3, "-");
        passwordValue.textContent = item.suggestedPassword;
    });

    let updatedBtn;
    let ignoreBtn;

    function syncCardStatus() {
        statusBadge.textContent = item.status;
        card.classList.toggle("is-updated", item.status === "Updated");
        card.classList.toggle("is-ignored", item.status === "Ignored");
        updatedBtn.textContent = item.status === "Updated" ? "Undo Updated" : "Mark Updated";
        ignoreBtn.textContent = item.status === "Ignored" ? "Restore" : "Ignore";
        updateProgressText();
    }

    updatedBtn = createActionButton("Mark Updated", "btn btn-secondary", () => {
        item.status = item.status === "Updated" ? "Pending" : "Updated";
        syncCardStatus();
    });

    ignoreBtn = createActionButton("Ignore", "btn btn-ghost", () => {
        item.status = item.status === "Ignored" ? "Pending" : "Ignored";
        syncCardStatus();
    });

    actions.append(copyBtn, regenBtn, phraseBtn, updatedBtn, ignoreBtn);
    card.append(header, meta, passwordBox, actions);
    return card;
}

function renderQueue() {
    if (!resultsEl || !state) return;
    resultsEl.replaceChildren();

    if (state.queue.length === 0) {
        const empty = document.createElement("p");
        empty.className = "empty-state";
        empty.textContent = "No reused or breached passwords detected.";
        resultsEl.append(empty);
        resultsEl.hidden = false;
        return;
    }

    const fragment = document.createDocumentFragment();
    state.queue.forEach((item, index) => {
        fragment.append(createCard(item, index));
    });

    resultsEl.append(fragment);
    resultsEl.hidden = false;
}

function runFromCsvText(csvText) {
    // Read and immediately wipe the optional breached password input
    const hint = breachInput ? breachInput.value : "";
    if (breachInput) breachInput.value = "";

    try {
        const parsed = parseBrowserCsv(csvText);
        const result = runTriage(parsed.entries, hint);

        const queue = result.queue.map((item) => ({
            serviceName: item.serviceName || item.rootDomain || "Unknown service",
            rootDomain: item.rootDomain || "unknown",
            username: item.username || "",
            tier: item.tier || "Low",
            sharedAccountCount: Number(item.sharedAccountCount) || 0,
            actionUrl: item.actionUrl || "",
            status: "Pending",
            suggestedPassword: defaultPasswordForTier(item.tier)
        }));

        state = {
            stats: result.stats,
            skippedRows: parsed.skippedRows || 0,
            queue
        };

        renderSummary();
        renderQueue();

        setStatus(
            queue.length > 0
                ? `Triaged ${result.stats.rawRows} rows. ${queue.length} accounts flagged.`
                : `Triaged ${result.stats.rawRows} rows. No reused or breached passwords found.`
        );
    } catch (err) {
        setStatus(err?.message || "Could not parse this CSV file.", true);
    }
}

function clearSession() {
    if (state && state.queue) {
        for (const item of state.queue) {
            item.suggestedPassword = "";
        }
    }
    state = null;
    progressEl = null;

    if (csvInput) csvInput.value = "";
    if (breachInput) breachInput.value = "";
    if (summaryEl) {
        summaryEl.replaceChildren();
        summaryEl.hidden = true;
    }
    if (resultsEl) {
        resultsEl.replaceChildren();
        resultsEl.hidden = true;
    }
    setStatus("Session cleared.");
}

// Event listeners
if (demoBtn) {
    demoBtn.addEventListener("click", () => {
        runFromCsvText(DEMO_CSV);
    });
}

if (csvInput) {
    csvInput.addEventListener("change", async () => {
        const file = csvInput.files && csvInput.files[0];
        if (!file) return;

        if (file.size > MAX_CSV_BYTES) {
            csvInput.value = "";
            setStatus("File is larger than 10 MB — make sure you picked a browser password CSV.", true);
            return;
        }

        try {
            const text = await file.text();
            runFromCsvText(text);
        } catch {
            setStatus("Could not read the selected file.", true);
        } finally {
            // Reset so selecting the same file again still triggers "change"
            csvInput.value = "";
        }
    });
}

if (clearBtn) {
    clearBtn.addEventListener("click", clearSession);
}

if (breachInput) {
    breachInput.addEventListener("keydown", (event) => {
        if (event.key === "Enter") event.preventDefault();
    });
}