
const TWO_PART_SUFFIXES = new Set([
    "co.in", "gov.in", "nic.in", "ac.in", "org.in", "net.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.sg"
]);

const CRITICAL_DOMAINS = new Set([
    "google.com", "gmail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "apple.com", "proton.me", "protonmail.com",
    "zoho.com", "zoho.in", "hdfcbank.com", "icicibank.com", "sbi.co.in",
    "axisbank.com", "kotak.com", "zerodha.com", "groww.in", "upstox.com",
    "angelone.in", "paytm.com", "phonepe.com", "paypal.com", "stripe.com"
]);

const HIGH_KEYWORDS = [
    "amazon.", "flipkart.com", "myntra.com", "irctc.co.in",
    "makemytrip.com", "linkedin.com", "github.com", "microsoft.com",
    "dropbox.com", "adobe.com"
];

const DIRECT_RESET_URLS = new Map([
    ["google.com", "https://myaccount.google.com/signinoptions/password"],
    ["gmail.com", "https://myaccount.google.com/signinoptions/password"],
    ["zoho.com", "https://accounts.zoho.com/home#security/security_pwd"],
    ["zoho.in", "https://accounts.zoho.in/home#security/security_pwd"],
    ["github.com", "https://github.com/settings/security"],
    ["linkedin.com", "https://www.linkedin.com/mypreferences/d/manage-by-type/security"],
    ["microsoft.com", "https://account.live.com/password/Change"],
    ["outlook.com", "https://account.live.com/password/Change"],
    ["apple.com", "https://appleid.apple.com/account/manage"],
    ["icloud.com", "https://appleid.apple.com/account/manage"],
    ["amazon.in", "https://www.amazon.in/gp/css/account/info/view.html"],
    ["amazon.com", "https://www.amazon.com/gp/css/account/info/view.html"],
    ["flipkart.com", "https://www.flipkart.com/account"],
    ["zerodha.com", "https://console.zerodha.com/account/security"]
]);

function toLowerAscii(value) {
    return value.replace(/[A-Z]/g, ch =>
        String.fromCharCode(ch.charCodeAt(0) + 32)
    );
}

function isIPv4(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}


// 1. Extract canonical root domain

export function extractRootDomain(rawUrl, fallbackName = "") {
    const uri = toLowerAscii(String(rawUrl ?? "").trim());

    if (!uri) {
        return fallbackName.trim()
            ? toLowerAscii(fallbackName.trim())
            : "unknown";
    }

    // Handle Android Credential Manager / Chrome app URIs
    if (uri.startsWith("android://")) {
        let body = uri.slice("android://".length);

        const slash = body.indexOf("/");
        if (slash !== -1) {
            body = body.slice(0, slash);
        }

        const at = body.indexOf("@");

        if (at !== -1) {
            const left = body.slice(0, at);
            const right = body.slice(at + 1);

            body = left.includes(".") ? left : right;
        }

        return "android:" + body;
    }

    let parsed;

    try {
        parsed = new URL(
            uri.includes("://") ? uri : "https://" + uri
        );
    } catch {
        return fallbackName.trim()
            ? toLowerAscii(fallbackName.trim())
            : "unknown";
    }

    const hostname = toLowerAscii(parsed.hostname);

    if (!hostname) {
        return fallbackName.trim()
            ? toLowerAscii(fallbackName.trim())
            : "unknown";
    }

    // Preserve IP addresses and single-label hosts
    if (
        isIPv4(hostname) ||
        hostname.startsWith("[") ||
        !hostname.includes(".")
    ) {
        return hostname;
    }

    const labels = hostname.split(".");
    const lastTwo = labels.slice(-2).join(".");

    if (
        labels.length >= 3 &&
        TWO_PART_SUFFIXES.has(lastTwo)
    ) {
        return labels.slice(-3).join(".");
    }

    return lastTwo;
}


// 2. Deduplicate browser credential entries

function deduplicateEntries(rawEntries) {
    const seen = new Set();
    const uniqueEntries = [];

    for (const entry of rawEntries) {
        const rootDomain = extractRootDomain(
            entry.url ?? entry.rawUrl,
            entry.name ?? ""
        );

        const serviceName = entry.name?.trim() || rootDomain;

        const normalized = {
            ...entry,
            rawUrl: entry.rawUrl ?? entry.url ?? "",
            rootDomain,
            serviceName,
            username: (entry.username ?? "").trim()
        };

        const key = JSON.stringify([
            rootDomain,
            toLowerAscii(normalized.username),
            normalized.password
        ]);

        if (seen.has(key)) {
            continue;
        }

        seen.add(key);
        uniqueEntries.push(normalized);
    }

    return uniqueEntries;
}


// 3. Detect password mutation bases

function mutationBase(password) {
    // Match C++ ASCII lowercase behaviour
    let base = toLowerAscii(password);

    // Strip trailing ASCII digits and punctuation.
    // Deliberately do not strip whitespace.
    while (base.length > 0) {
        const code = base.charCodeAt(base.length - 1);

        const isDigit = code >= 48 && code <= 57;

        const isPunctuation =
            (code >= 33 && code <= 47) ||
            (code >= 58 && code <= 64) ||
            (code >= 91 && code <= 96) ||
            (code >= 123 && code <= 126);

        if (isDigit || isPunctuation) {
            base = base.slice(0, -1);
        } else {
            break;
        }
    }

    return base.length >= 5 ? base : "";
}


// 4. Classify account impact

export function classifyImpactTier(entry) {
    const domain = toLowerAscii(entry.rootDomain);
    const name = toLowerAscii(entry.serviceName);

    if (CRITICAL_DOMAINS.has(domain)) {
        return "Critical";
    }

    if (
        domain.endsWith(".gov") ||
        domain.endsWith(".gov.in") ||
        domain.endsWith(".nic.in") ||
        domain.endsWith(".gov.uk") ||
        ["bank", "finance", "invest", "tax"].some(
            keyword => domain.includes(keyword)
        ) ||
        ["bank", "netbanking", "tax", "demat"].some(
            keyword => name.includes(keyword)
        )
    ) {
        return "Critical";
    }

    if (
        HIGH_KEYWORDS.some(keyword => domain.includes(keyword))
    ) {
        return "High";
    }

    return "Low";
}


// 5. Resolve password-change / account URLs

export function buildActionUrl(entry) {
    const domain = entry.rootDomain;

    if (
        domain.startsWith("android:") ||
        isIPv4(domain) ||
        domain === "unknown"
    ) {
        return entry.rawUrl;
    }

    if (DIRECT_RESET_URLS.has(domain)) {
        return DIRECT_RESET_URLS.get(domain);
    }

    return entry.rawUrl || ("https://" + domain);
}


// 6. Run the complete triage engine

export function runTriage(rawEntries, breachedHint = "") {
    const rawRows = rawEntries.length;

    const entries = deduplicateEntries(rawEntries);

    const exactCounts = new Map();
    const baseCounts = new Map();

    // Pass 1: Count exact and mutation clusters

    for (const entry of entries) {
        const password = entry.password;

        exactCounts.set(
            password,
            (exactCounts.get(password) ?? 0) + 1
        );

        const base = mutationBase(password);

        if (base) {
            baseCounts.set(
                base,
                (baseCounts.get(base) ?? 0) + 1
            );
        }
    }

    const breachedBase = breachedHint.length > 0
        ? mutationBase(breachedHint)
        : "";

    const queue = [];

    // Pass 2: Identify compromised entries

    for (const entry of entries) {
        const password = entry.password;

        const exactCount = exactCounts.get(password) ?? 0;

        const base = mutationBase(password);

        const baseCount = base
            ? baseCounts.get(base) ?? 0
            : 0;

        const matchesHintExact =
            breachedHint.length > 0 &&
            password === breachedHint;

        const matchesHintBase =
            breachedBase !== "" &&
            base !== "" &&
            base === breachedBase;

        const isCompromised =
            exactCount >= 2 ||
            baseCount >= 2 ||
            matchesHintExact ||
            matchesHintBase;

        if (!isCompromised) {
            continue;
        }

        const totalInCluster = Math.max(exactCount, baseCount);

        const sharedAccountCount = totalInCluster > 1
            ? totalInCluster - 1
            : 1;

        const tier = classifyImpactTier(entry);

        const matchReasons = [];

        if (exactCount >= 2) {
            matchReasons.push("Exact reuse");
        }

        if (baseCount >= 2) {
            matchReasons.push("Variation match");
        }

        if (matchesHintExact || matchesHintBase) {
            matchReasons.push("Breached hint");
        }

        queue.push({
            serviceName: entry.serviceName,
            rootDomain: entry.rootDomain,
            username: entry.username,
            tier,
            sharedAccountCount,
            actionUrl: buildActionUrl(entry),
            status: "Pending",
            suggestedPassword: "",
            matchReasons,

            // Internal sorting metadata.
            _isExact: exactCount >= 2 || matchesHintExact
        });
    }

    // Sort: Critical > High > Low,
    // then blast radius, exact match, and root domain.

    const tierRank = {
        Critical: 2,
        High: 1,
        Low: 0
    };

    queue.sort((a, b) => {
        if (tierRank[a.tier] !== tierRank[b.tier]) {
            return tierRank[b.tier] - tierRank[a.tier];
        }

        if (a.sharedAccountCount !== b.sharedAccountCount) {
            return b.sharedAccountCount - a.sharedAccountCount;
        }

        if (a._isExact !== b._isExact) {
            return Number(b._isExact) - Number(a._isExact);
        }

        if (a.rootDomain < b.rootDomain) return -1;
        if (a.rootDomain > b.rootDomain) return 1;

        return 0;
    });

    // Remove internal metadata before returning.
    for (const action of queue) {
        delete action._isExact;
    }

    const critical = queue.filter(
        entry => entry.tier === "Critical"
    ).length;

    const high = queue.filter(
        entry => entry.tier === "High"
    ).length;

    const low = queue.filter(
        entry => entry.tier === "Low"
    ).length;

    return {
        stats: {
            rawRows,
            uniqueCount: entries.length,
            rescueCount: queue.length,
            critical,
            high,
            low
        },
        queue
    };
}
