#pragma once

#include "credential.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <vector>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <bcrypt.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    #include <stdlib.h>
#else
    #include <cerrno>
    #include <sys/random.h>
#endif

namespace xoan {

namespace detail {

// Fills a buffer with cryptographically secure random bytes from the OS kernel.
// Throws std::runtime_error if the OS CSPRNG fails (never falls back to rand()).
inline void fill_random_bytes(std::uint8_t* buffer, std::size_t length) {
    if (length == 0) {
        return;
    }

#ifdef _WIN32
    const NTSTATUS status = BCryptGenRandom(
        nullptr,
        static_cast<PUCHAR>(buffer),
        static_cast<ULONG>(length),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("OS CSPRNG failure: BCryptGenRandom failed");
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    arc4random_buf(buffer, length);
#else
    std::size_t offset = 0;
    while (offset < length) {
        const ssize_t bytes_read = getrandom(buffer + offset, length - offset, 0);
        if (bytes_read < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error("OS CSPRNG failure: getrandom failed");
        }
        offset += static_cast<std::size_t>(bytes_read);
    }
#endif
}

inline std::uint32_t random_u32() {
    std::uint32_t value = 0;
    fill_random_bytes(reinterpret_cast<std::uint8_t*>(&value), sizeof(value));
    return value;
}

// Returns a uniform random index in [0, bound) without modulo bias
inline std::size_t uniform_index(std::size_t bound) {
    if (bound <= 1) {
        return 0;
    }
    const std::uint32_t range = static_cast<std::uint32_t>(bound);
    // Largest multiple of 'range' that fits in uint32_t: (2^32 - range) % range
    const std::uint32_t threshold = (0U - range) % range;

    while (true) {
        const std::uint32_t r = random_u32();
        if (r >= threshold) {
            return static_cast<std::size_t>(r % range);
        }
    }
}

// Scrubs a temporary stack/vector buffer so generated secrets do not linger
inline void wipe_char_vector(std::vector<char>& buf) noexcept {
    if (!buf.empty()) {
#ifdef _WIN32
        SecureZeroMemory(buf.data(), buf.size());
#else
        volatile char* p = buf.data();
        for (std::size_t i = 0; i < buf.size(); ++i) {
            p[i] = '\0';
        }
    #if defined(__GNUC__) || defined(__clang__)
        asm volatile("" : : "r"(p) : "memory");
    #endif
#endif
    }
    buf.clear();
}

} // namespace detail

// Generates a unique, unambiguous high-entropy password (default: 18 chars).
// Excludes look-alike characters (0, O, 1, l, I) for human readability and
// guarantees at least 1 uppercase, 1 lowercase, 1 digit, and 1 symbol.
inline SecureBuffer generate_strong_password(std::size_t length = 18) {
    if (length < 12) {
        throw std::invalid_argument("Password length must be at least 12 characters");
    }

    static constexpr std::string_view kUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static constexpr std::string_view kLower   = "abcdefghijkmnopqrstuvwxyz";
    static constexpr std::string_view kDigits  = "23456789";
    static constexpr std::string_view kSymbols = "!@#$%^&*-_=+?";
    static constexpr std::string_view kAll =
        "ABCDEFGHJKLMNPQRSTUVWXYZ"
        "abcdefghijkmnopqrstuvwxyz"
        "23456789"
        "!@#$%^&*-_=+?";

    std::vector<char> staging(length);

    // 1. Guarantee one character from each required class (satisfies strict bank rules)
    staging[0] = kUpper[detail::uniform_index(kUpper.size())];
    staging[1] = kLower[detail::uniform_index(kLower.size())];
    staging[2] = kDigits[detail::uniform_index(kDigits.size())];
    staging[3] = kSymbols[detail::uniform_index(kSymbols.size())];

    // 2. Fill remaining positions uniformly from the combined alphabet
    for (std::size_t i = 4; i < length; ++i) {
        staging[i] = kAll[detail::uniform_index(kAll.size())];
    }

    // 3. Cryptographic Fisher-Yates shuffle so guaranteed classes aren't predictable
    for (std::size_t i = length - 1; i > 0; --i) {
        const std::size_t j = detail::uniform_index(i + 1);
        const char tmp = staging[i];
        staging[i] = staging[j];
        staging[j] = tmp;
    }

    SecureBuffer result(std::string_view(staging.data(), staging.size()));
    detail::wipe_char_vector(staging);
    return result;
}

// Generates a human-typable passphrase (e.g., "Cedar-Falcon-Orbit-74")
// Ideal for primary email or master accounts a user occasionally types manually
inline SecureBuffer generate_passphrase(std::size_t word_count = 3, char separator = '-') {
    if (word_count < 3) {
        throw std::invalid_argument("Passphrase must contain at least 3 words");
    }

    static constexpr std::array<std::string_view, 64> kWords = {
        "Amber",  "Anchor", "Atlas",  "Bamboo", "Beacon", "Birch",  "Breeze", "Canyon",
        "Cedar",  "Cobalt", "Comet",  "Copper", "Coral",  "Cosmos", "Crest",  "Crystal",
        "Cypress","Delta",  "Dune",   "Eclipse","Emerald","Falcon", "Fjord",  "Flint",
        "Forest", "Glacier","Granite","Harbor", "Horizon","Indigo", "Island", "Jasper",
        "Kestrel","Lagoon", "Lantern","Laurel", "Lotus",  "Marble", "Meadow", "Meteor",
        "Mirage", "Monarch","Nebula", "Nectar", "Oasis",  "Obsidian","Opal",  "Orbit",
        "Osprey", "Pebble", "Phoenix","Pine",   "Quartz", "Redwood","Ridge",  "River",
        "Saffron","Sequoia","Silver", "Solstice","Summit","Timber", "Topaz",  "Zenith"
    };

    std::vector<char> staging;
    staging.reserve(word_count * 9 + 4);

    for (std::size_t i = 0; i < word_count; ++i) {
        if (i > 0) {
            staging.push_back(separator);
        }
        const std::string_view word = kWords[detail::uniform_index(kWords.size())];
        staging.insert(staging.end(), word.begin(), word.end());
    }

    // Append a 2-digit number (10..99) to satisfy legacy site digit requirements
    staging.push_back(separator);
    const std::size_t two_digit = 10 + detail::uniform_index(90);
    staging.push_back(static_cast<char>('0' + (two_digit / 10)));
    staging.push_back(static_cast<char>('0' + (two_digit % 10)));

    SecureBuffer result(std::string_view(staging.data(), staging.size()));
    detail::wipe_char_vector(staging);
    return result;
}

// Populates every RescueAction in the checklist with a fresh, unique secret
inline void populate_rescue_passwords(std::vector<RescueAction>& plan) {
    for (auto& action : plan) {
        if (action.tier == ImpactTier::Critical) {
            // Primary email/banking gets a 20-char high-entropy string
            action.suggested_password = generate_strong_password(20);
        } else {
            action.suggested_password = generate_strong_password(18);
        }
    }
}

} // namespace xoan