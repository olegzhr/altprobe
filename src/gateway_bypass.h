#pragma once
#include <string>

// Explicit routes avoid inferring a bypass from missing Gateway telemetry.
// Configure only client-side observations, excluding gateways and approved egress.
inline bool directAiPath(const std::string& paths, const std::string& consumer,
                         const std::string& client, const std::string& remote,
                         const std::string& sni) {
    if (consumer.empty() || client.empty() || remote.empty() || sni.empty() ||
        sni.find_first_of(",|") != std::string::npos) return false;
    const auto key = consumer + "|" + client + "|" + remote + "|" + sni;
    return ("," + paths + ",").find("," + key + ",") != std::string::npos;
}
