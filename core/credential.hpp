#pragma once

#include "secure_buffer.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace xoan {

// Ordered by severity so entries can be sorted directly via (a.tier > b.tier)
enum class ImpactTier : std::uint8_t {
    Low      = 1,
    High     = 2,
    Critical = 3
};

enum class ActionStatus : std::uint8_t {
    Pending = 0,
    Updated = 1,
    Ignored = 2
};

inline constexpr std::string_view to_string(ImpactTier tier) noexcept {
    switch (tier) {
        case ImpactTier::Critical: return "CRITICAL";
        case ImpactTier::High:     return "HIGH";
        case ImpactTier::Low:      return "LOW";
    }
    return "UNKNOWN";
}

// Represents one parsed, normalized account from a browser CSV export
struct CredentialEntry {
    std::string service_name;
    std::string raw_url;
    std::string root_domain;
    std::string username;
    SecureBuffer password;

    ImpactTier tier = ImpactTier::Low;
    int reuse_group_id = -1;       // -1 = unique/safe; >= 0 = shared cluster ID
    bool is_exact_match = false;   // true = identical string, false = mutation
};

// Represents one prioritized item in the user's guided rescue checklist
struct RescueAction {
    std::string service_name;
    std::string root_domain;
    std::string username;
    std::string action_url;

    ImpactTier tier = ImpactTier::Low;
    int shared_account_count = 0;  // Count of other accounts using this password
    SecureBuffer suggested_password;
    ActionStatus status = ActionStatus::Pending;
};

} // namespace xoan