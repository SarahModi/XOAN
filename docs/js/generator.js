
// docs/js/generator.js
// XOAN browser-side credential generator.
// Uses Web Crypto only. Never falls back to Math.random().

const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER = "abcdefghijkmnopqrstuvwxyz";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*-_=+?";

const ALL_CHARS = UPPER + LOWER + DIGITS + SYMBOLS;

// Keep this list identical to core/passgen.hpp for Phase 1 parity.
// Phase 2: consider replacing it with a larger EFF-style wordlist.
const WORDLIST = [
    "Amber", "Anchor", "Atlas", "Bamboo", "Beacon", "Birch", "Breeze", "Canyon",
    "Cedar", "Cobalt", "Comet", "Copper", "Coral", "Cosmos", "Crest", "Crystal",
    "Cypress", "Delta", "Dune", "Eclipse", "Emerald", "Falcon", "Fjord", "Flint",
    "Forest", "Glacier", "Granite", "Harbor", "Horizon", "Indigo", "Island", "Jasper",
    "Kestrel", "Lagoon", "Lantern", "Laurel", "Lotus", "Marble", "Meadow", "Meteor",
    "Mirage", "Monarch", "Nebula", "Nectar", "Oasis", "Obsidian", "Opal", "Orbit",
    "Osprey", "Pebble", "Phoenix", "Pine", "Quartz", "Redwood", "Ridge", "River",
    "Saffron", "Sequoia", "Silver", "Solstice", "Summit", "Timber", "Topaz", "Zenith"
];

/**
 * Returns an unbiased cryptographically secure integer in [0, max - 1].
 */
export function randomInt(max) {
    if (!globalThis.crypto?.getRandomValues) {
        throw new Error(
            "XOAN requires Web Crypto. Use HTTPS or localhost in a supported browser."
        );
    }

    if (
        !Number.isInteger(max) ||
        max <= 0 ||
        max > 0x100000000
    ) {
        throw new RangeError("max must be an integer between 1 and 2^32");
    }

    const buf = new Uint32Array(1);
    const range = 0x100000000;
    const limit = range - (range % max);

    while (true) {
        globalThis.crypto.getRandomValues(buf);

        if (buf[0] < limit) {
            return buf[0] % max;
        }
    }
}

/**
 * Generates a password with at least one character from each class.
 * Matches the C++ CLI character sets, minimum length and shuffle.
 */
export function generateStrongPassword(length = 18) {
    if (!Number.isSafeInteger(length) || length < 12) {
        throw new RangeError(
            "Password length must be an integer of at least 12 characters"
        );
    }

    const chars = [
        UPPER[randomInt(UPPER.length)],
        LOWER[randomInt(LOWER.length)],
        DIGITS[randomInt(DIGITS.length)],
        SYMBOLS[randomInt(SYMBOLS.length)]
    ];

    while (chars.length < length) {
        chars.push(ALL_CHARS[randomInt(ALL_CHARS.length)]);
    }

    // Fisher-Yates shuffle: hide the guaranteed character positions.
    for (let i = chars.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }

    return chars.join("");
}

/**
 * Generates a passphrase with at least 3 words and a random 2-digit suffix.
 * Example: Cedar-Falcon-Orbit-74
 */
export function generatePassphrase(wordCount = 3, separator = "-") {
    if (!Number.isSafeInteger(wordCount) || wordCount < 3) {
        throw new RangeError(
            "Passphrase must contain at least 3 words"
        );
    }

    if (typeof separator !== "string" || separator.length !== 1) {
        throw new TypeError("separator must be a single character");
    }

    const words = [];

    for (let i = 0; i < wordCount; i++) {
        words.push(WORDLIST[randomInt(WORDLIST.length)]);
    }

    // Match C++: append separator and a random number from 10 through 99.
    const twoDigitNumber = 10 + randomInt(90);

    return words.join(separator) + separator + twoDigitNumber;
}
