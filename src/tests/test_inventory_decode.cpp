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

#include "inventory_decode.h"
#include "inventory.h"
#include <cassert>
#include <mutex>
#include <stdexcept>

static const std::string prefix = R"({"asset":"gateway","projectId":"project","policyTargetVersion":2,"agentAuthVersion":1,"requireAgentKey":true,"endpoints":[],"agents":[)";

int main() {
    PolicyInventory snapshot;
    bool managed = false;
    const std::string discovered = R"({"id":"7","assetName":"gateway","correlationUid":"","blockStatus":"active"})";
    // Discovery without UID is valid. It grants no authenticated identity.
    decodeInventory(prefix + discovered + "],\"patterns\":[]}", "gateway", "project", true, snapshot, managed);
    assert(snapshot.agents.size() == 1 && snapshot.agents[0].correlationUid.empty());
    assert(snapshot.agents[0].bindingAssetName.empty() && managed);

    const std::string credential = R"({"id":"7","assetName":"gateway","correlationUid":"auth:apisix:consumer-7","blockStatus":"active","keyId":")" +
        std::string(32, 'a') + R"(","keyHash":")" + std::string(64, 'b') + R"(","keyStatus":"active"})";
    decodeInventory(prefix + credential + "]}", "gateway", "project", true, snapshot, managed);
    assert(snapshot.agents[0].keyHash.size() == 64 && snapshot.agents[0].bindingAssetName == "gateway");
    const auto epoch = credential.substr(0, credential.size() - 1) + ",\"keyExpiresAt\":0}";
    decodeInventory(prefix + epoch + "]}", "gateway", "project", true, snapshot, managed);
    assert(snapshot.agents[0].keyExpiresAt && *snapshot.agents[0].keyExpiresAt == 0);
    // The collector uses the same parser but never retains authentication hashes.
    decodeInventory(prefix + credential + "]}", "gateway", "project", false, snapshot, managed);
    assert(snapshot.agents[0].keyHash.empty() && snapshot.agents[0].keyId.empty());
    // Strict expiry typing; malformed values cannot become a non-expiring key.
    for (const auto& invalid_expiry : {"\"tomorrow\"", "1.5", "9223372036854775808"}) {
        bool failed = false;
        const auto row = credential.substr(0, credential.size() - 1) + ",\"keyExpiresAt\":" + invalid_expiry + "}";
        try { decodeInventory(prefix + row + "]}", "gateway", "project", true, snapshot, managed); }
        catch (const std::exception&) { failed = true; }
        assert(failed);
    }
    decodeInventory(prefix + credential + "]}", "gateway", "project", false, snapshot, managed);
    assert(snapshot.agents[0].correlationUid == "auth:apisix:consumer-7");

    for (const auto& invalid : {
            prefix + credential + "," + credential + "]}",
            prefix + R"({"id":"7","assetName":"gateway","bindingAssetName":"gateway","correlationUid":"","blockStatus":"active"}]})",
            prefix + R"({"id":"7","assetName":"another","correlationUid":"","blockStatus":"active"}]})"}) {
        bool failed = false;
        try { decodeInventory(invalid, "gateway", "project", true, snapshot, managed); }
        catch (const std::exception&) { failed = true; }
        assert(failed);
    }
    bool wrong_project = false;
    try { decodeInventory(prefix + discovered + "]}", "gateway", "other", true, snapshot, managed); }
    catch (const std::exception&) { wrong_project = true; }
    assert(wrong_project);

    // MCP catalog timestamps are epoch milliseconds published by Alertflex.
    const std::string mcp_prefix = R"({"asset":"gateway","projectId":"project","policyTargetVersion":2,"agentAuthVersion":1,"requireAgentKey":true,"endpoints":[],"agents":[],"mcp_tools":[)";
    const std::string tool = R"({"name":"read_file","description":"d","endpointPath":"/mcp","inputSchema":{"type":"object"},"createdAt":1000,"lastChanged":2000})";
    decodeInventory(mcp_prefix + tool + "]}", "gateway", "project", false, snapshot, managed);
    assert(snapshot.mcp_tools.size() == 1);
    assert(snapshot.mcp_tools[0].createdAtMs == 1000 && snapshot.mcp_tools[0].lastChangedMs == 2000);
    const std::string mcp_all = R"({"asset":"gateway","projectId":"project","policyTargetVersion":2,"agentAuthVersion":1,"requireAgentKey":true,"mcpCatalogTimestampFormat":"epoch_ms","endpoints":[],"agents":[],"mcp_tools":[],"mcp_resources":[{"uri":"file:///a","name":"a","createdAt":3000,"lastChanged":4000}],"mcp_prompts":[{"name":"p","createdAt":5000,"lastChanged":6000}]})";
    decodeInventory(mcp_all, "gateway", "project", false, snapshot, managed);
    assert(snapshot.mcp_resources[0].createdAtMs == 3000 && snapshot.mcp_resources[0].lastChangedMs == 4000);
    assert(snapshot.mcp_prompts[0].createdAtMs == 5000 && snapshot.mcp_prompts[0].lastChangedMs == 6000);
    const std::string legacy_catalog = R"({"asset":"gateway","projectId":"project","policyTargetVersion":2,"agentAuthVersion":1,"requireAgentKey":true,"endpoints":[],"agents":[],"mcp_tools":[{"name":"t","createdAt":"Fri Nov 27 12:00:00 UTC 2026","lastChanged":""}],"mcp_resources":[{"uri":"file:///a","createdAt":""}],"mcp_prompts":[{"name":"p","lastChanged":"Fri Nov 27 12:00:00 UTC 2026"}]})";
    decodeInventory(legacy_catalog, "gateway", "project", false, snapshot, managed);
    assert(snapshot.targetDecisionsPresent && snapshot.requireAgentKey);
    assert(snapshot.mcp_tools[0].createdAtMs == 0 && snapshot.mcp_tools[0].lastChangedMs == 0);
    assert(snapshot.mcp_resources[0].createdAtMs == 0 && snapshot.mcp_prompts[0].lastChangedMs == 0);
    // The advertised epoch format still rejects a string or invalid number.
    const auto epoch_catalog_prefix = R"({"mcpCatalogTimestampFormat":"epoch_ms",)" + mcp_prefix.substr(1);
    for (const auto& bad : {
            std::string(R"({"name":"t","createdAt":1000,"lastChanged":"2026-01-01T00:00:00Z"})"),
            std::string(R"({"name":"t","createdAt":1,"lastChanged":-5})"),
            std::string(R"({"name":"t","createdAt":1,"lastChanged":1.5})")}) {
        bool failed = false;
        try { decodeInventory(epoch_catalog_prefix + bad + "]}", "gateway", "project", false, snapshot, managed); }
        catch (const std::exception&) { failed = true; }
        assert(failed);
    }

    // Drift-context lookup: an object created or changed inside the window is
    // reported, an object outside it is not, and an endpoint-scoped baseline
    // shadows the wildcard entry with the same name.
    Inventory probe;
    const long long now = 100000;
    PolicyInventory live;
    McpTool changed;
    changed.name = "read_file"; changed.endpointPath = "/mcp";
    changed.createdAtMs = 1000; changed.lastChangedMs = now - 60000;
    live.mcp_tools.push_back(changed);
    auto fresh = probe.resolveMcpDriftContext(live, "tool", "read_file", "/mcp", 1800, now);
    assert(fresh.recently_changed && fresh.age_ms == 60000);
    auto stale = probe.resolveMcpDriftContext(live, "tool", "read_file", "/mcp", 1800, now + 1800000);
    assert(!stale.recently_changed);
    auto disabled = probe.resolveMcpDriftContext(live, "tool", "read_file", "/mcp", 0, now);
    assert(!disabled.recently_changed);
    McpTool created;
    created.name = "new_tool"; created.endpointPath = "/mcp"; created.createdAtMs = now - 1000;
    live.mcp_tools.push_back(created);
    auto created_ctx = probe.resolveMcpDriftContext(live, "tool", "new_tool", "/mcp", 1800, now);
    assert(created_ctx.recently_changed && created_ctx.age_ms == 1000);
    McpTool wildcard;
    wildcard.name = "scoped"; wildcard.createdAtMs = now - 7200000; wildcard.lastChangedMs = now - 7200000;
    McpTool scoped;
    scoped.name = "scoped"; scoped.endpointPath = "/mcp/server"; scoped.lastChangedMs = now - 1000;
    live.mcp_tools.push_back(wildcard);
    live.mcp_tools.push_back(scoped);
    auto scoped_ctx = probe.resolveMcpDriftContext(live, "tool", "scoped", "/mcp/server", 1800, now);
    assert(scoped_ctx.recently_changed && scoped_ctx.age_ms == 1000);
    auto wildcard_ctx = probe.resolveMcpDriftContext(live, "tool", "scoped", "/elsewhere", 1800, now);
    assert(!wildcard_ctx.recently_changed);

    // Enrichment wires the lookup into real events: a call to a tool changed
    // one minute ago carries drift context, a day-old change does not.
    {
        const long wall_now = eventTimeMillis(0);
        PolicyInventory served;
        served.version = 7;
        McpTool recent;
        recent.name = "read_file"; recent.endpointPath = "/mcp";
        recent.createdAtMs = wall_now - 7200000;
        recent.lastChangedMs = wall_now - 60000;
        served.mcp_tools.push_back(recent);
        {
            std::lock_guard<std::mutex> lock(policy_inventory_mutex);
            policy_inventory = served;
        }
        policy_inventory_version.store(served.version);
        CObject::mcp_drift_window_sec = 1800;
        Event call;
        call.url = "/mcp";
        call.request_body = R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}})";
        probe.enrich(call, true);
        assert(call.mcp_drift_context && call.mcp_drift_age_ms >= 59000 && call.mcp_drift_age_ms <= 61000);
        {
            std::lock_guard<std::mutex> lock(policy_inventory_mutex);
            policy_inventory.mcp_tools[0].lastChangedMs = wall_now - 86400000;
        }
        Event old_call;
        old_call.url = "/mcp";
        old_call.request_body = call.request_body;
        probe.enrich(old_call, true);
        assert(!old_call.mcp_drift_context);
    }

    // Multi-mode proxy assignment: typed, deduplicated and scoped to one asset.
    {
        PolicyInventory assigned;
        bool managed_assignment = false;
        const std::string body = prefix + credential +
            R"(],"proxyConsumers":["7","8"],"proxyUnassigned":true})";
        decodeInventory(body, "gateway", "project", true, assigned, managed_assignment);
        assert(assigned.proxy_consumers.size() == 2 && assigned.proxy_consumers[1] == "8");
        assert(assigned.proxy_unassigned);
        decodeInventory(prefix + credential + "]}", "gateway", "project", true,
                        assigned, managed_assignment);
        assert(assigned.proxy_consumers.empty() && !assigned.proxy_unassigned);
        for (const auto& invalid : {
                prefix + credential + R"(],"proxyConsumers":["7","7"]})",
                prefix + credential + R"(],"proxyConsumers":["07"]})",
                prefix + credential + R"(],"proxyConsumers":["7a"]})",
                prefix + credential + R"(],"proxyConsumers":"7"})",
                prefix + credential + R"(],"proxyConsumers":["7"],"proxyUnassigned":"true"})"}) {
            bool failed = false;
            try { decodeInventory(invalid, "gateway", "project", true, assigned, managed_assignment); }
            catch (const std::exception&) { failed = true; }
            assert(failed);
        }
    }
}
