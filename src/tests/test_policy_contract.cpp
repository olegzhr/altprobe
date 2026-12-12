#include "inventory_decode.h"

#include <cassert>
#include <fstream>
#include <sstream>
#include <string>

// The same snapshot Alertflex serves to ctrlprobe must select the same profile
// and the same detector directions in Altprobe.
int main() {
    std::ifstream input(POLICY_CONTRACT_FIXTURE);
    assert(input.good());
    std::stringstream body;
    body << input.rdbuf();

    PolicyInventory inventory;
    bool managed = false;
    decodeInventory(body.str(), "contract-asset", "contract-project", true, inventory, managed);
    assert(inventory.defaults_profile_id == "defaults");
    assert(inventory.endpoints.size() == 4);
    assert(inventory.endpoints[0].type == "mcp");
    assert(inventory.endpoints[0].method == "tools/call");
    assert(inventory.endpoints[0].identity == "mcp:tools/call:/mcp");
    assert(inventory.endpoints[1].identity == "mcp:tools/list:/mcp");
    assert(inventory.endpoints[3].identity == "rest:POST:/legacy");

    const auto profile = [&](const std::string& method, const std::string& path,
                             const std::string& protocol) {
        return inventory.findProfile(method, path, "", protocol);
    };

    const AltProfile* call = profile("tools/call", "/mcp", "mcp");
    assert(call != nullptr && call->id == "pii-block");
    assert(call->nemo.enabled && call->nemo.inspect_request && !call->nemo.inspect_response);
    assert(!call->ollama.enabled && !call->internal.enabled);

    const AltProfile* list = profile("tools/list", "/mcp", "mcp");
    assert(list != nullptr && list->id == "mcp-list");
    assert(list->ollama.enabled && !list->ollama.inspect_request && list->ollama.inspect_response);
    assert(!list->nemo.enabled);

    // Conflicting profiles on one MCP path: an unknown operation is defaults.
    const AltProfile* unknown = profile("POST", "/mcp", "mcp");
    assert(unknown != nullptr && unknown->id == "defaults");

    const AltProfile* rest = profile("POST", "/rest", "rest");
    assert(rest != nullptr && rest->id == "pii-block");
    assert(profile("GET", "/rest", "rest")->id == "defaults");
    return 0;
}
