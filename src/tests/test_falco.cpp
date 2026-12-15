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

#include "falco.h"
#include "bounded_json.h"
#include <cstdlib>
#include <iostream>
#include <string>

namespace {
void expect(bool condition, const std::string &message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        std::exit(1);
    }
}
bool has(const std::string &value, const std::string &needle) {
    return value.find(needle) != std::string::npos;
}
FalcoObservation parse(const std::string &line) {
    FalcoObservation observation;
    expect(parseFalcoRecord(line, "node-a", "42", "agent-a", observation), "record must parse");
    Json document;
    expect(parseBoundedJson(observation.ocsf, document) && document.kind == 'o',
           "OCSF output must be one complete JSON object");
    expect(document.get("class_uid") && document.get("class_uid")->kind == 'd' &&
                   document.get("class_uid")->text == std::to_string(observation.class_uid),
           "OCSF class_uid must match the sink route");
    return observation;
}
} // namespace

int main() {
    const std::string sample =
            R"({"uuid":"6b1c2f5e","output":"12:00:00: Critical MCP Shell Execution bash -c curl","priority":"Critical","rule":"MCP Shell Execution","time":"2026-12-10T12:00:00.123456789Z","source":"syscall","tags":["alertflex","mcp"],"output_fields":{"container.id":"c1","container.name":"agent","container.image":"repo/agent:1","k8s.pod.uid":"p1","k8s.pod.name":"agent-0","k8s.ns.name":"ai","proc.name":"bash","proc.pid":4242,"proc.ppid":4200,"proc.cmdline":"bash -c curl","proc.cwd":"/app","user.name":"agent","fd.name":"/etc/passwd","fd.cip":"10.1.2.3","fd.sip":"198.51.100.10","fd.cport":41000,"fd.sport":443,"fd.l4proto":"TCP"}})";
    auto parsed = parse(sample);
    expect(parsed.event.signal == SIG_TOOL_ABUSE, "MCP shell rule maps to tool abuse");
    expect(parsed.correlate, "mapped Falco alert enters correlation");
    expect(parsed.event.host_id == "node-a", "default host is used when Falco has no hostname");
    expect(parsed.event.consumer_id == "42" && parsed.event.consumer_name == "agent-a",
           "source-level consumer identity is applied");
    expect(parsed.event.source == 1 && parsed.event.provider == "falco", "runtime source identity");
    expect(parsed.event.src_ip == "10.1.2.3" && parsed.event.dst_ip == "198.51.100.10",
           "Falco fd endpoints are normalized");
    expect(parsed.event.src_port == 41000 && parsed.event.dst_port == 443, "Falco ports are normalized");
    expect(parsed.event.protocol == "tcp", "Falco protocol is lowercased");
    expect(parsed.event.process == "bash" && parsed.event.process_pid == 4242, "process fields");
    expect(parsed.event.command == "bash -c curl" && parsed.event.file_path == "/etc/passwd", "command and file");
    expect(parsed.event.container_id == "c1" && parsed.event.pod_name == "agent-0" &&
                   parsed.event.k8s_namespace == "ai",
           "container and Kubernetes identity");
    expect(parsed.event.ts == 1796904000123ULL, "Falco event time is parsed in milliseconds");

    expect(has(parsed.ocsf, "\"class_name\":\"Detection Finding\""), "OCSF class name");
    expect(has(parsed.ocsf, "\"category_name\":\"Findings\""), "OCSF category");
    expect(has(parsed.ocsf, "\"class_uid\":2004"), "OCSF class uid");
    expect(has(parsed.ocsf, "\"type_uid\":200401"), "OCSF type uid");
    expect(has(parsed.ocsf, "\"severity_id\":5,\"severity\":\"Critical\""), "Falco critical priority");
    expect(has(parsed.ocsf, "\"finding_info\":{\"title\":\"MCP Shell Execution\",\"uid\":\"6b1c2f5e\""),
           "finding_info identifies the Falco rule");
    expect(has(parsed.ocsf, "\"message\":\"12:00:00: Critical MCP Shell Execution bash -c curl\""),
           "Falco output is preserved");
    expect(has(parsed.ocsf,
               "\"process\":{\"name\":\"bash\",\"pid\":4242,\"cmd_line\":\"bash -c "
               "curl\",\"cwd\":\"/app\",\"file\":{\"path\":\"/etc/passwd\"},\"parent_process\":{\"pid\":4200}}"),
           "process is mapped to OCSF");
    expect(has(parsed.ocsf, "\"actor\":{\"user\":{\"name\":\"agent\"}}"), "user is mapped to actor");
    expect(has(parsed.ocsf, "\"container\":{\"uid\":\"c1\",\"name\":\"agent\",\"pod_uuid\":\"p1\",\"image\":{\"name\":"
                            "\"repo/agent:1\"}}"),
           "container is mapped to OCSF");
    expect(has(parsed.ocsf, "\"agent\":{\"id\":\"42\",\"name\":\"agent-a\"}"), "consumer is mapped to agent");
    expect(has(parsed.ocsf, "\"source_event_type\":\"falco\""), "source event type");
    expect(has(parsed.ocsf, "\"falco\":{\"uuid\":\"6b1c2f5e\",\"source\":\"syscall\",\"priority\":\"Critical\","
                            "\"signal\":\"SIG_TOOL_ABUSE\""),
           "Falco metadata is preserved in unmapped");
    expect(has(parsed.ocsf, "\"tags\":[\"alertflex\",\"mcp\"]"), "Falco tags are preserved");
    expect(has(parsed.ocsf, "\"output_fields\":{"), "raw Falco fields are preserved");

    const auto prempti = parse(
            R"({"rule":"Coding Agent Event Seen","source":"coding_agent","message":"Event seen | tool=Read","output_fields":{"tool.name":"Read"}})");
    expect(has(prempti.ocsf, "\"message\":\"Event seen | tool=Read\"") &&
                   has(prempti.ocsf, "\"desc\":\"Event seen | tool=Read\""),
           "Prempti's Falco message populates the OCSF message and finding description");
    expect(has(prempti.ocsf, "\"output_fields\":{\"tool.name\":\"Read\"}"),
           "Prempti's structured fields are preserved");

    const auto largeCorrelation = parse(
            R"({"rule":"Coding Agent Event Seen","source":"coding_agent","output_fields":{"correlation.id":16025713321881475207,"agent.pid":31,"tool.name":"Read"}})");
    expect(has(largeCorrelation.ocsf, "\"correlation.id\":\"16025713321881475207\"") &&
                   has(largeCorrelation.ocsf, "\"agent.pid\":31"),
           "full u64 correlation IDs are preserved as text without changing other field types");
    const auto nestedCorrelation = parse(
            R"({"rule":"Coding Agent Event Seen","source":"coding_agent","output_fields":{"correlation":{"id":16025713321881475207},"tool.name":"Read"}})");
    expect(has(nestedCorrelation.ocsf, "\"correlation\":{\"id\":\"16025713321881475207\"}"),
           "nested u64 correlation IDs are also kept as text");

    const auto model = parse(R"({"rule":"Coding Agent Event Seen","source":"coding_agent","tags":["coding_agent_seen"],"output_fields":{"agent.name":"langchain","agent.hook_event_name":"ModelEnd","agent.pid":31,"tool.name":"model"}})");
    expect(model.class_uid == 6003 && has(model.ocsf, "\"status_id\":1"), "LangChain model completion is API activity");
    expect(has(model.ocsf, "\"actor\":{\"process\":{\"name\":\"langchain\",\"pid\":31}}") && !has(model.ocsf, "finding_info"),
           "ordinary LangChain activity keeps its actor without generating a finding");
    const auto file = parse(R"({"rule":"Coding Agent Event Seen","source":"coding_agent","tags":["coding_agent_seen"],"output_fields":{"agent.name":"langchain","agent.hook_event_name":"FileReadStart","tool.name":"read_fixture","tool.real_file_path":"/work/input.txt"}})");
    expect(file.class_uid == 1001 && has(file.ocsf, "\"type_uid\":100102") && has(file.ocsf, "\"status_id\":0"),
           "a declared LangChain read attempt is file activity with unknown outcome");
    expect(has(file.ocsf, "\"file\":{\"name\":\"input.txt\",\"path\":\"/work/input.txt\""), "file target is mapped");
    const auto older_file = parse(R"({"rule":"Coding Agent Event Seen","source":"coding_agent","tags":["coding_agent_seen"],"output_fields":{"agent.name":"langchain","agent.hook_event_name":"FileReadStart","tool.input":"{\"file_path\":\"/work/input.txt\"}"}})");
    expect(older_file.class_uid == 1001 && older_file.event.file_path == "/work/input.txt", "older Prempti exposes the path in tool.input");
    const auto error = parse(R"({"rule":"Coding Agent Event Seen","source":"coding_agent","tags":["coding_agent_seen"],"output_fields":{"agent.name":"langchain","agent.hook_event_name":"ToolError","tool.name":"read_fixture"}})");
    expect(error.class_uid == 6003 && has(error.ocsf, "\"status_id\":2"), "a tool exception is API activity with failure status");
    const auto alert = parse(R"({"rule":"LangChain review signal","source":"coding_agent","tags":["coding_agent_seen","coding_agent_ask"],"output_fields":{"agent.name":"langchain","agent.hook_event_name":"PreToolUse"}})");
    expect(alert.class_uid == 2004 && has(alert.ocsf, "finding_info"), "a review verdict is always exported as a finding");

    const auto both = parse(R"({"rule":"Example rule","output":"Formatted output","message":"Fallback text"})");
    expect(has(both.ocsf, "\"message\":\"Formatted output\"") &&
                   has(both.ocsf, "\"desc\":\"Formatted output\""),
           "Falco output takes precedence over message");

    auto warning = parse(
            R"({"priority":"Warning","rule":"MCP Tool Invocation","time":"2026-12-10T12:00:01Z","output_fields":{"proc.pid":"7"}})");
    expect(warning.event.signal == SIG_PROC_BEHAVIOR, "tool invocation maps to process behavior");
    expect(has(warning.ocsf, "\"severity_id\":3,\"severity\":\"Medium\""), "warning priority maps to medium");

    auto unknown = parse(
            R"({"priority":"Notice","rule":"Unexpected file write","time":"2026-12-10T12:00:02Z","output_fields":{}})");
    expect(unknown.event.signal == SIG_UNKNOWN && !unknown.correlate,
           "unmapped Falco rules are exported but not correlated");
    expect(has(unknown.ocsf, "\"severity_id\":2,\"severity\":\"Low\""), "notice priority maps to low");

    // A supervisor prefix is ignored, and nested output_fields are accepted.
    auto nested = parse(
            R"([falco] {"priority":"Critical","rule":"A2A Agent Card File Access","time":"2026-12-10T12:00:03Z","output_fields":{"fd":{"cip":"10.0.0.5"},"proc":{"pid":9}}})");
    expect(nested.event.src_ip == "10.0.0.5" && nested.event.process_pid == 9, "nested Falco fields are accepted");
    expect(nested.event.signal == SIG_A2A_AGENT_CARD_DISCOVERY, "A2A card rule mapping");

    // The legacy Redis shipper wrapped the record in a message object.
    auto wrapped = parse(
            R"({"message":{"agent":{"id":"43","name":"agent-b"},"priority":"Error","rule":"MCP Network Client","time":"2026-12-10T12:00:04Z","output_fields":{"fd.cip":"10.0.0.6","fd.sip":"198.51.100.6","fd.sport":443}}})");
    expect(wrapped.event.signal == SIG_PROC_NET_CLIENT && wrapped.event.src_ip == "10.0.0.6",
           "legacy message envelope is accepted");
    expect(wrapped.event.consumer_id == "43" && wrapped.event.consumer_name == "agent-b",
           "per-record agent identity overrides the source default");

    expect(mapFalcoToSignal("MCP IPC Unix Socket") == SIG_MCP_IPC, "IPC rule mapping");
    expect(mapFalcoToSignal("A2A Push Notification Callback") == SIG_A2A_PUSH_NOTIFICATION, "A2A push rule mapping");
    expect(mapFalcoToSignal("MCP Runtime Secret Discovery") == SIG_SECRET_ACCESS, "secret rule mapping");
    expect(mapFalcoToSignal("AI Agent Lateral Movement") == SIG_LATERAL_MOVEMENT, "lateral rule mapping");

    auto findingUid = [](const FalcoObservation& event) {
        Json doc;
        expect(parseBoundedJson(event.ocsf, doc), "finding parses as JSON");
        const auto* finding = doc.get("finding_info");
        expect(finding != nullptr, "finding_info is present");
        return finding->string("uid");
    };
    const auto first = parse(R"({"rule":"Repeated Rule","time":"2026-12-10T12:00:00.001001Z","output":"first"})");
    const auto replay = parse(R"({"rule":"Repeated Rule","time":"2026-12-10T12:00:00.001001Z","output":"first"})");
    const auto second = parse(R"({"rule":"Repeated Rule","time":"2026-12-10T12:00:00.001002Z","output":"first"})");
    expect(findingUid(first) == findingUid(replay), "replay preserves the derived finding UID");
    expect(findingUid(first) != findingUid(second), "recurrent findings retain different UIDs");

    FalcoObservation invalid;
    expect(!parseFalcoRecord(R"({"priority":"Warning"})", "node-a", "", "", invalid),
           "record without rule or output is rejected");
    expect(!parseFalcoRecord(R"({"message":"Unstructured log line"})", "node-a", "", "", invalid),
           "a plain log message does not qualify as a Falco alert");
    expect(!parseFalcoRecord("not-json", "node-a", "", "", invalid), "non-JSON line is rejected");

    std::cout << "PASS Falco runtime normalization, OCSF mapping and signal mapping\n";
    return 0;
}
