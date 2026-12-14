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

// Docker Sandboxes audit: decision semantics, reasons and risk wiring.

#include "bounded_json.h"
#include "cobject.h"
#include "correlator.h"
#include "detection.h"
#include "docker_sandboxes.h"
#include <cstdlib>
#include <iostream>
#include <string>

namespace {
void expect(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        std::exit(1);
    }
}

bool has(const std::string& value, const std::string& needle) {
    return value.find(needle) != std::string::npos;
}

std::string record(const std::string& action, const std::string& decision,
                   const std::string& mode, const std::string& extra = "") {
    return std::string("{\"audit_event_id\":\"evt-1\",\"timestamp\":\"2026-12-13T07:00:00.123456789Z\",") +
           "\"schema_version\":\"1.340.0\",\"action_type\":\"" + action + "\",\"decision\":\"" + decision +
           "\",\"enforcement_mode\":\"" + mode + "\",\"username\":\"lab.user\"," +
           "\"user_email\":\"lab.user@example.invalid\",\"hostname\":\"lab-host\"," +
           "\"sandbox_id\":\"sandbox-1\",\"audit_session_id\":\"session-1\"," +
           "\"policy_rule\":\"local:rule-1\",\"policy_source\":\"local\","
           "\"policy_denial_code\":\"POLICY_DENIAL_CODE_POLICY_DENY\"," +
           "\"deny_reason\":[\"denied: rule matched op(action=net:connect:tcp)\"]," +
           (extra.empty() ? "" : extra + ",") + "\"client_name\":\"sbx\"}";
}
}  // namespace

int main() {
    // Use the repository weights file: a stale installed copy must not
    // change the expected scoring of this regression.
#ifdef DOCKER_SANDBOX_WEIGHTS
    CObject::scoring_weights_path = DOCKER_SANDBOX_WEIGHTS;
#endif

    // Local policy is enforced even with organization governance off.
    DockerSandboxObservation deny;
    expect(parseDockerSandboxAudit(record("network_egress", "AUDIT_DECISION_DENY", "off",
                                          "\"resource_id\":\"example.invalid:443\","
                                          "\"network_egress\":{\"destination_port\":\"443\",\"protocol\":\"tcp\"}"),
                                   "", "", deny),
           "deny record must parse");
    expect(deny.class_uid == 4001, "deny maps to 4001");
    expect(has(deny.ocsf, "\"status_id\":2"), "denied request becomes status 2");
    expect(has(deny.ocsf, "\"policy_blocked\":true"), "denied request carries policy_blocked");
    expect(has(deny.ocsf, "\"severity_id\":3"), "deny is medium severity");
    expect(has(deny.ocsf, "denied: rule matched op(action=net:connect:tcp)"), "deny reason is preserved");
    expect(!has(deny.ocsf, "lab.user@example.invalid"), "email never reaches OCSF");
    expect(deny.correlate && deny.event.signal == SIG_POLICY_DENY, "deny feeds the risk engine");
    expect(deny.event.policy_decision == "deny" && deny.event.dst_port == 443, "event carries the decision");

    DockerSandboxObservation audit;
    expect(parseDockerSandboxAudit(record("network_egress", "AUDIT_DECISION_DENY", "audit"), "", "", audit),
           "audit evaluation must parse");
    expect(has(audit.ocsf, "\"status_id\":0") && has(audit.ocsf, "\"severity_id\":1"), "audit denial is informational");
    expect(!has(audit.ocsf, "policy_blocked") && !audit.correlate, "audit evaluation is not block evidence");

    DockerSandboxObservation allow;
    expect(parseDockerSandboxAudit(record("network_egress", "AUDIT_DECISION_ALLOW", "off",
                                          "\"resource_id\":\"example.com:443\","
                                          "\"network_egress\":{\"destination_port\":\"443\",\"protocol\":\"tcp\"}"),
                                   "", "", allow),
           "allow record must parse");
    expect(has(allow.ocsf, "\"status_id\":1"), "allowed request becomes status 1");
    expect(!has(allow.ocsf, "policy_blocked"), "allowed request is not blocked");
    expect(has(allow.ocsf, "\"severity_id\":1"), "allow stays informational");
    expect(!allow.correlate, "allow is not risk evidence");

    DockerSandboxObservation pii;
    expect(parseDockerSandboxAudit(record("pii_detection", "", "",
                                          "\"pii_detection\":{\"entities\":[{\"type\":\"EMAIL_ADDRESS\",\"count\":2}]}"),
                                   "", "", pii),
           "data detection must parse");
    expect(pii.class_uid == 2004, "data detection maps to 2004");
    expect(has(pii.ocsf, "\"severity_id\":3"), "data detection is medium severity");
    expect(has(pii.ocsf, "EMAIL_ADDRESS:2"), "entity summary is preserved");
    expect(pii.correlate && pii.event.signal == SIG_CORPORATE_DATA_CONTEXT,
           "data detection feeds the risk engine");
    expect(makeKey(deny.event) == makeKey(pii.event), "same host and sandbox share an entity window");
    pii.event.sandbox_id = "sandbox-2";
    expect(makeKey(deny.event) != makeKey(pii.event), "different sandboxes on one host do not merge");
    pii.event.sandbox_id = deny.event.sandbox_id;
    pii.event.host_id = "another-host";
    expect(makeKey(deny.event) != makeKey(pii.event), "sandbox IDs on different hosts do not merge");

    const auto unattributed = R"({"audit_event_id":"evt-2","schema_version":"1.340.0",
        "timestamp":"2026-12-13T07:00:00Z","action_type":"pii_detection","hostname":"lab-host"})";
    expect(parseDockerSandboxAudit(unattributed, "", "", pii) && !pii.correlate,
           "a host alone cannot identify a sandbox");
    expect(parseDockerSandboxAudit(unattributed, "42", "agent", pii) && pii.correlate &&
           makeKey(pii.event) == "consumer:42", "configured Consumer joins the Consumer correlation window");

    DockerSandboxObservation unknown;
    expect(parseDockerSandboxAudit(record("new_action", "", ""), "", "", unknown),
           "unknown action must not be dropped");
    expect(unknown.class_uid == 0, "unknown action falls back to base event");

    // A single denial stays below HIGH; a denial combined with tool access in
    // the same entity window reaches HIGH and produces an Alertflex incident.
    Features denial_only{};
    denial_only.policy_deny_count = 1;
    denial_only.stage_mask = STAGE_NETWORK;
    expect(classify(scoreAPI(denial_only)) == MEDIUM, "a single enforced denial stays at Medium");

    Features denial_tool{};
    denial_tool.policy_deny_count = 1;
    denial_tool.tool_call_count = 1;
    denial_tool.stage_mask = STAGE_NETWORK | STAGE_TOOL;
    expect(classify(scoreAPI(denial_tool)) >= HIGH, "denial plus tool access becomes HIGH");

    CObject::detection_enabled = true;
    CObject::opensearch_enable = true;
    CObject::opensearch_url = "http://127.0.0.1:0";
    DockerSandboxes source;
    const auto line = record("network_egress", "AUDIT_DECISION_DENY", "off");
    expect(!source.processLine(line) && !source.processLine(line), "an unavailable sink is retried");
    expect(q_docker_sandboxes_correlator.read_available() == 1, "sink retries do not duplicate correlation evidence");
    CObject::opensearch_enable = false;
    expect(source.processLine(line) && q_docker_sandboxes_correlator.read_available() == 1,
           "completing a retry does not enqueue the same event again");

    std::cout << "PASS Docker Sandboxes decision, reason and risk mapping\n";
    return 0;
}
