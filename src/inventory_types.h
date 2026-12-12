/*
 *   Copyright 2021-2026 Oleg Zharkov
 *
 *   Licensed under the Apache License, Version 2.0 (the "License").
 *   You may not use this file except in compliance with the License.
 *   A copy of the License is located at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   or in the "license" file accompanying this file. This file is distributed
 *   on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 *   express or implied. See the License for the specific language governing
 *   permissions and limitations under the License.
 */

#pragma once
#include <string>
#include <vector>
#include <chrono>
#include <cstdint>
#include <map>
#include <algorithm>
#include <optional>
using std::string;
using std::vector;

// ==============================
// ENDPOINT MODEL
// ==============================
class Endpoint {
  public:
    string path;
    string method;
    string type;
    string pipeline;
    int logbody;
    bool authorizationReady = false;
    bool accessApproved = false;
    string blockStatus = "active";
    bool attachmentsAllowed = true;
    string status;
    int apicalls;
    string profile_id;
    // Canonical Alertflex identity: <protocol>:<operation>:<path>. Probes
    // validate it but resolve by protocol/operation/path fields.
    string identity;

    Endpoint() {
        Reset();
    }

    void Reset() {
        path.clear();
        method.clear();
        type.clear();
        pipeline = "indef";
        logbody = 0;
        authorizationReady = false;
        accessApproved = false;
        blockStatus = "active";
        attachmentsAllowed = true;
        status.clear();
        apicalls = 0;
        profile_id.clear();
        identity.clear();
    }
};

// ==============================
// MCP MODELS
// ==============================
struct McpTool {
    string name;
    string description;
    string endpointPath;
    string inputSchema;
    string inputSchemaKey; // Typed, order-independent comparison key.
    bool hasInputSchema = false;
    bool hasDescription = false;
    // Epoch milliseconds published by Alertflex. 0 means the server did not
    // provide the timestamp, so no drift-context decision is possible.
    int64_t createdAtMs = 0;
    int64_t lastChangedMs = 0;
};

struct McpResource {
    string uri;
    string name;
    string description;
    string mimeType;
    string endpointPath;
    int64_t createdAtMs = 0;
    int64_t lastChangedMs = 0;
    bool hasName = false;
    bool hasDescription = false;
    bool hasMimeType = false;
};

struct McpPrompt {
    string name;
    string description;
    string template_str;
    string argumentsKey;
    bool hasArguments = false;
    bool hasDescription = false;
    bool hasTemplate = false;
    string endpointPath;
    int64_t createdAtMs = 0;
    int64_t lastChangedMs = 0;
};

// ==============================
// TRACE PATTERNS
// ==============================
// Replaces the old per-event "Trigger" model. Instead of matching a single
// request body/url in isolation, a pattern describes a *chain* of events
// that belong to the same agent (see trace.h). Patterns are delivered
// through the same inventory channel as a top-level "patterns" array
// alongside "endpoints"/"mcp_tools"/etc.
//
// The old single-string Trigger payload is intentionally not supported here:
// Alertflex now publishes only canonical TracePattern objects.
struct TraceEvent; // defined in trace.h

struct TraceCondition {
    string track; // "HTTP" / "MCP" / "A2A" / "SECURITY"; empty = any
    string url_contains;
    string http_method;
    string mcp_method;
    string body_contains;
    int status_eq = -1; // < 0 = ignore status
    bool case_sensitive = true;

    bool matches(const TraceEvent &e) const;

    // True when the condition constrains nothing. Such conditions would match
    // every event, so the parser drops them instead of accepting a pattern
    // that accidentally fires on everything.
    bool isEmpty() const {
        return track.empty() && url_contains.empty() && http_method.empty() && mcp_method.empty() &&
               body_contains.empty() && status_eq < 0;
    }
};

struct TracePattern {
    string id;
    string source = "*";  // proxy / otel / *
    string track = "*";   // "HTTP" / "MCP" / "A2A" / "SECURITY" / "*"
    int window_sec = 300; // tracing window (seconds)
    int min_events = 2;
    int cooldown_sec = 60; // suppress re-emission of the same chain
    int pattern_severity = 1;

    vector<TraceCondition> conditions;
    bool order_strict = false;

    bool appliesTo(const TraceEvent &e) const;
    bool matches(const vector<TraceEvent> &chain) const;
};

// ==============================
// CLIENT AGENT DECISIONS
// ==============================

struct InventoryAgent {
    std::optional<int64_t> keyExpiresAt; // UTC epoch milliseconds; nullopt = no expiry.
    string keyId, keyHash, keyStatus;
    string id;
    string name;
    string ip; // Observed address, never an enforcement identity.
    string version;
    string jsonRpc;
    string assetName;
    uint64_t apiCalls = 0;
    string blockStatus;
    string blockIncidentId;
    string blockReason;
    uint64_t blockedAt = 0;
    bool autoBlockEnabled = false;
    string bindingAssetName;
    string correlationUid;
    uint64_t createdAt = 0;
    uint64_t lastObserved = 0;
    string consumerGroupId;
    int riskScore = 0;
    std::optional<uint64_t> tokensUsedToday;
};

// ==============================
// INVENTORY STRUCTURE
// ==============================
struct DiscoveryTarget {
    string type, path, method, state;
    bool alerted = false;
    string route_template;
};

struct ConsumerGroupEndpoint {
    string protocol = "mcp";
    string method;
    string path;
    string tool;
    string action = "allow";
    int priority = 100;
};

struct ConsumerGroup {
    string id;
    string name;
    bool enabled = true;
    string policyMode = "allow_list";
    uint64_t maxTokensPerDay = 0;
    int riskScoreThreshold = 0;
    uint64_t version = 0;
    vector<ConsumerGroupEndpoint> endpoints;
};

// Altprobe pipeline of a content-check profile. Selection only: provider
// addresses, models and prompts stay in the probe configuration.
struct AltProbeDetector {
    bool enabled = false;
    bool inspect_request = true;
    bool inspect_response = true;
};

struct AltProfile {
    string id;
    string name;
    string sha256;
    uint64_t version = 0;
    AltProbeDetector internal;
    bool modsec = true;
    AltProbeDetector nemo;
    AltProbeDetector ollama;
};

struct PolicyInventory {
    bool asset_known = true;
    bool agentAuthPresent = false;
    bool requireAgentKey = false;
    bool requireAgentGroup = false;
    int64_t tokenUsageValidUntil = 0;
    string accessPolicyRevision;
    vector<DiscoveryTarget> discovery_targets;
    vector<Endpoint> endpoints;
    vector<InventoryAgent> agents;
    vector<ConsumerGroup> consumer_groups;
    bool targetDecisionsPresent = false;
    bool agentsPresent = false;
    vector<McpTool> mcp_tools;
    vector<McpResource> mcp_resources;
    vector<McpPrompt> mcp_prompts;
    vector<TracePattern> patterns;
    // Multi-mode proxy log: consumers assigned to this probe (each gets its own
    // Redis list) and whether this probe owns the unassigned fallback list.
    std::map<string, AltProfile> profiles;
    string defaults_profile_id;
    vector<string> proxy_consumers;
    bool proxy_unassigned = false;
    uint64_t version = 0;
    std::chrono::steady_clock::time_point fetchedAt{};
    // Resolve the same protocol, operation and path used by discovery and access policy.
    // Canonical identity: protocol + operation + path. Duplicate discovery rows
    // are prevented by an identity upsert, so this is a straight match with one
    // contract fallback: an unknown JSON-RPC operation may use the only explicit
    // profile on that path, never a guess between tool-scoped profiles.
    const AltProfile *findProfile(const string &method, const string &path, const string &route_template = "",
                                  const string &protocol = "rest") const {
        const bool rest = protocol == "rest";
        string verb = method;
        if (rest) {
            std::transform(verb.begin(), verb.end(), verb.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
        }
        const auto protocolOf = [](const Endpoint &endpoint) {
            string type = endpoint.type;
            std::transform(type.begin(), type.end(), type.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            if (type.empty() || type == "http")
                type = "rest";
            return type;
        };
        const auto explicitProfile = [&](const Endpoint &endpoint) {
            return !endpoint.profile_id.empty() && endpoint.profile_id != defaults_profile_id;
        };
        const auto lookup = [&](const string &id) -> const AltProfile * {
            if (id.empty())
                return nullptr;
            const auto found = profiles.find(id);
            return found == profiles.end() ? nullptr : &found->second;
        };

        const Endpoint *exact = nullptr;
        for (const auto &endpoint : endpoints) {
            if (protocolOf(endpoint) != protocol)
                continue;
            if (endpoint.path == path && endpoint.method == verb) {
                exact = &endpoint;
                break;
            }
        }
        if (exact == nullptr && rest && !route_template.empty()) {
            for (const auto &endpoint : endpoints) {
                if (protocolOf(endpoint) != protocol)
                    continue;
                if (endpoint.path == route_template && endpoint.method == verb) {
                    exact = &endpoint;
                    break;
                }
            }
        }
        if (exact != nullptr) {
            // Existing inventories can contain duplicate observations of the same
            // operation. Preserve an explicit assignment on an exact duplicate.
            if (!explicitProfile(*exact)) {
                for (const auto &endpoint : endpoints) {
                    if (endpoint.path == exact->path && endpoint.method == verb &&
                        protocolOf(endpoint) == protocol && explicitProfile(endpoint))
                        return lookup(endpoint.profile_id);
                }
            }
            return lookup(explicitProfile(*exact) ? exact->profile_id : defaults_profile_id);
        }

        if (!rest) {
            string agreed;
            bool conflict = false;
            int matches = 0;
            for (const auto &endpoint : endpoints) {
                if (protocolOf(endpoint) != protocol || endpoint.path != path || !explicitProfile(endpoint))
                    continue;
                ++matches;
                if (agreed.empty())
                    agreed = endpoint.profile_id;
                else if (agreed != endpoint.profile_id)
                    conflict = true;
            }
            if (matches > 0 && !conflict)
                return lookup(agreed);
        }
        return lookup(defaults_profile_id);
    }
};