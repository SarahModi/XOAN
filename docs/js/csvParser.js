
export function parseRfc4180(text) {
    // Remove optional UTF-8 BOM
    if (text.startsWith("\uFEFF")) {
        text = text.slice(1);
    }

    const rows = [];
    let currentRow = [];
    let field = "";
    let inQuotes = false;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const next = text[i + 1];

        if (inQuotes) {
            if (ch === '"') {
                if (next === '"') {
                    field += '"';
                    i++;
                } else {
                    inQuotes = false;
                }
            } else {
                field += ch;
            }
        } else {
            if (ch === '"' && field.length === 0) {
                inQuotes = true;
            } else if (ch === ",") {
                currentRow.push(field);
                field = "";
            } else if (ch === "\r" || ch === "\n") {
                // Handle Windows CRLF
                if (ch === "\r" && next === "\n") {
                    i++;
                }

                currentRow.push(field);

                // Ignore completely blank lines
                if (currentRow.some((cell) => cell.length > 0)) {
                    rows.push(currentRow);
                }

                currentRow = [];
                field = "";
            } else {
                field += ch;
            }
        }
    }

    // Flush the final row (even without trailing newline)
    if (field.length > 0 || currentRow.length > 0) {
        currentRow.push(field);
        rows.push(currentRow);
    }

    if (inQuotes) {
        throw new Error("Malformed CSV: unclosed quoted field.");
    }

    return rows;
}


export function parseBrowserCsv(text) {
    const rows = parseRfc4180(text);

    if (rows.length < 2) {
        return {
            entries: [],
            skippedRows: 0
        };
    }

    // Dynamically identify columns
    const headers = rows[0].map((header) =>
        header.trim().toLowerCase()
    );

    const nameIdx = headers.indexOf("name");
    const urlIdx = headers.indexOf("url");
    const usernameIdx = headers.indexOf("username");
    const passIdx = headers.indexOf("password");

    if (urlIdx === -1 || passIdx === -1) {
        throw new Error(
            "Invalid CSV: required URL or password column is missing."
        );
    }

    const entries = [];
    let skippedRows = 0;

    for (let r = 1; r < rows.length; r++) {
        const row = rows[r];

        const name = (row[nameIdx] ?? "").trim();
        const url = (row[urlIdx] ?? "").trim();
        const username = (row[usernameIdx] ?? "").trim();

        // Never trim passwords!
        const password = row[passIdx] ?? "";

        if (url === "" || password.length === 0) {
            skippedRows++;
            continue;
        }

        entries.push({
            name,
            url,
            username,
            password
        });
    }

    return {
        entries,
        skippedRows
    };
}
