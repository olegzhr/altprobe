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
#include "metrics.h"
#include "ids_json.h"
#include "correlator.h"
#include <algorithm>
#include <initializer_list>
#include <openssl/sha.h>

namespace {
const Json &falcoFieldValue(const Json &fields, const std::string &key) {
    static const Json empty;
    if (fields.kind != 'o' || key.empty())
        return empty;

    // Newer Falco builds emit flat dotted keys ("fd.cip"), while some
    // integrations keep the same names as nested objects. Accept both forms
    // so the mapping does not depend on the producer's JSON layout.
    if (const Json *direct = fields.get(key))
        return *direct;

    const Json *node = &fields;
    size_t start = 0;
    while (start < key.size()) {
        const size_t dot = key.find('.', start);
        const std::string part = key.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        node = node->get(part);
        if (!node)
            return empty;
        if (dot == std::string::npos)
            return *node;
        start = dot + 1;
    }
    return empty;
}

std::string falcoField(const Json &fields, const std::string &key) {
    const Json &value = falcoFieldValue(fields, key);
    if (value.kind != 's' && value.kind != 'd')
        return "";
    const std::string &text = value.text;
    if (text == "<NA>" || text == "<N/A>" || text == "indef" || text == "-" || text == "<nil>")
        return "";
    return text;
}

long falcoNumber(const Json &fields, const std::string &key) {
    const Json &value = falcoFieldValue(fields, key);
    if (value.kind != 'd' && value.kind != 's')
        return 0;
    try {
        size_t used = 0;
        const long number = std::stol(value.text, &used);
        return used == value.text.size() ? number : 0;
    } catch (...) {
        return 0;
    }
}

bool containsAny(const std::string &value, const std::initializer_list<const char *> needles) {
    for (const char *needle : needles) {
        if (value.find(needle) != std::string::npos)
            return true;
    }
    return false;
}

int falcoSeverityId(const std::string &priority) {
    // OCSF severity_id: 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical.
    const std::string value = lowerCopy(priority);
    if (value == "emergency" || value == "alert" || value == "critical")
        return 5;
    if (value == "error")
        return 4;
    if (value == "warning")
        return 3;
    if (value == "notice")
        return 2;
    return 1;
}

const char *falcoSeverityName(int severity_id) {
    switch (severity_id) {
    case 5:
        return "Critical";
    case 4:
        return "High";
    case 3:
        return "Medium";
    case 2:
        return "Low";
    default:
        return "Informational";
    }
}

void appendProcessJson(std::string &json, const Event &e, const Json &fields) {
    const long parent_pid = falcoNumber(fields, "proc.ppid");
    const bool has_process = !e.process.empty() || e.process_pid > 0 || !e.command.empty() ||
                             !falcoField(fields, "proc.cwd").empty() || !e.file_path.empty();
    if (!has_process)
        return;

    json += ",\"process\":{";
    bool first = true;
    auto field = [&](const char *name, const std::string &value) {
        if (value.empty())
            return;
        if (!first)
            json += ",";
        first = false;
        json += jsonQuote(name) + ":" + jsonQuote(value);
    };
    field("name", e.process);
    if (e.process_pid > 0) {
        if (!first)
            json += ",";
        first = false;
        json += "\"pid\":" + std::to_string(e.process_pid);
    }
    field("cmd_line", e.command);
    field("cwd", falcoField(fields, "proc.cwd"));
    if (!e.file_path.empty()) {
        if (!first)
            json += ",";
        first = false;
        json += "\"file\":{\"path\":" + jsonQuote(e.file_path) + "}";
    }
    if (parent_pid > 0) {
        if (!first)
            json += ",";
        json += "\"parent_process\":{\"pid\":" + std::to_string(parent_pid) + "}";
    }
    json += "}";
}

void appendContainerJson(std::string &json, const Event &e, const Json &fields) {
    const std::string image = falcoField(fields, "container.image");
    if (e.container_id.empty() && e.container_name.empty() && image.empty() && e.pod_id.empty())
        return;

    json += ",\"container\":{";
    bool first = true;
    auto field = [&](const char *name, const std::string &value) {
        if (value.empty())
            return;
        if (!first)
            json += ",";
        first = false;
        json += jsonQuote(name) + ":" + jsonQuote(value);
    };
    field("uid", e.container_id);
    field("name", e.container_name);
    field("pod_uuid", e.pod_id);
    if (!image.empty()) {
        if (!first)
            json += ",";
        json += "\"image\":{\"name\":" + jsonQuote(image) + "}";
    }
    json += "}";
}

bool falcoHasTag(const Json& doc, const std::string& tag) {
    const auto* tags = doc.get("tags");
    if (!tags) return false;
    if (tags->kind == 's') return tags->text == tag;
    return tags->kind == 'a' && std::any_of(tags->children.begin(), tags->children.end(),
        [&](const auto& entry) { return entry.second.kind == 's' && entry.second.text == tag; });
}

int falcoActivityClass(const Json& doc, const Json& fields, const std::string& hook, const std::string& file) {
    // The catch-all Prempti audit rule carries lifecycle telemetry. Other Falco
    // rules remain findings even when they inspect the same LangChain event.
    if (idsField(doc, "source") != "coding_agent" || falcoField(fields, "agent.name") != "langchain" ||
        !falcoHasTag(doc, "coding_agent_seen") || falcoHasTag(doc, "coding_agent_deny") ||
        falcoHasTag(doc, "coding_agent_ask")) return 2004;
    if (hook == "FileReadStart" && !file.empty()) return 1001;
    if (hook == "PreToolUse" || hook == "FileReadStart" || hook == "ToolEnd" || hook == "ToolError" ||
        hook == "ModelEnd" || hook == "ModelError") return 6003;
    return 2004;
}

std::string langChainReadPath(const Json& fields) {
    auto file = falcoField(fields, "tool.real_file_path");
    if (file.empty()) file = falcoField(fields, "tool.file_path");
    if (!file.empty()) return file;
    // Older Prempti builds expose the declared path only in tool.input.
    const auto& input = falcoFieldValue(fields, "tool.input");
    if (input.kind == 'o') return idsField(input, "file_path");
    Json payload;
    return input.kind == 's' && parseBoundedJson(input.text, payload, 16384, 64) ? idsField(payload, "file_path") : "";
}

void stringifyFalcoCorrelationId(Json& fields) {
    // Prempti correlation nonces are u64. SIEMs commonly infer signed 64-bit
    // mappings from JSON integers and reject values above i64::MAX, so keep
    // the full value in a consistently typed decimal string.
    auto stringify = [](Json& value) {
        if (value.kind == 'd')
            value.kind = 's';
    };
    for (auto& child : fields.children) {
        if (child.first == "correlation.id")
            stringify(child.second);
        else if (child.first == "correlation" && child.second.kind == 'o') {
            for (auto& nested : child.second.children) {
                if (nested.first == "id")
                    stringify(nested.second);
            }
        }
    }
}

std::string falcoFindingFields(const Event& e, const Json& doc, const std::string& source, const std::string& message) {
    const std::string title = e.rule.empty() ? "falco_alert" : e.rule;
    std::string finding_uid = idsField(doc, "uuid");
    if (finding_uid.empty()) {
        // Use the original timestamp precision and payload so a replay has the
        // same identity and two firings of one rule can be distinguished.
        const std::string identity = jsonQuote(e.host_id) + ":" + wireJson(doc);
        unsigned char digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char *>(identity.data()), identity.size(), digest);
        finding_uid = "falco:";
        static constexpr char hex[] = "0123456789abcdef";
        for (const auto byte : digest) {
            finding_uid += hex[byte >> 4];
            finding_uid += hex[byte & 0x0f];
        }
    }

    std::string finding = ",\"finding_info\":{\"title\":" + jsonQuote(title) + ",\"uid\":" + jsonQuote(finding_uid);
    if (!message.empty())
        finding += ",\"desc\":" + jsonQuote(message);
    if (!source.empty())
        finding += ",\"types\":[" + jsonQuote(source) + "]";
    return finding + "}";
}

std::string falcoOcsfJson(const Event& e, const Json& doc, const Json& fields, int cls, const std::string& hook) {
    std::string message = idsField(doc, "output");
    if (message.empty()) message = idsField(doc, "message");
    const std::string priority = idsField(doc, "priority");
    const std::string source = idsField(doc, "source");
    const int severity_id = falcoSeverityId(priority);
    std::string class_fields = "\"severity_id\":" + std::to_string(severity_id) +
        ",\"severity\":" + jsonQuote(falcoSeverityName(severity_id));
    if (cls == 2004) {
        class_fields += falcoFindingFields(e, doc, source, message);
    } else {
        const auto agent_pid = falcoNumber(fields, "agent.pid");
        class_fields += ",\"actor\":{\"process\":{\"name\":\"langchain\"";
        if (agent_pid > 0) class_fields += ",\"pid\":" + std::to_string(agent_pid);
        class_fields += "}}";
        if (cls == 1001) {
            const auto separator = e.file_path.find_last_of("/\\");
            const auto name = separator == std::string::npos ? e.file_path : e.file_path.substr(separator + 1);
            class_fields += ",\"status_id\":0,\"file\":{\"name\":" + jsonQuote(name) +
                ",\"path\":" + jsonQuote(e.file_path) + ",\"type_id\":0}";
        } else {
            const int status = (hook == "ToolError" || hook == "ModelError") ? 2 :
                (hook == "ToolEnd" || hook == "ModelEnd") ? 1 : 0;
            class_fields += ",\"status_id\":" + std::to_string(status) +
                ",\"api\":{\"operation\":" + jsonQuote(falcoField(fields, "tool.name")) +
                ",\"service\":{\"name\":\"LangChain\"}}";
        }
    }
    if (!message.empty())
        class_fields += ",\"message\":" + jsonQuote(message);

    appendProcessJson(class_fields, e, fields);
    if (cls == 2004 && !e.user.empty())
        class_fields += ",\"actor\":{\"user\":{\"name\":" + jsonQuote(e.user) + "}}";
    appendContainerJson(class_fields, e, fields);

    std::string falco_unmapped = "\"falco\":{";
    bool first = true;
    auto add = [&](const char *name, const std::string &value) {
        if (value.empty())
            return;
        if (!first)
            falco_unmapped += ",";
        first = false;
        falco_unmapped += jsonQuote(name) + ":" + jsonQuote(value);
    };
    add("uuid", idsField(doc, "uuid"));
    add("source", source);
    add("priority", priority);
    add("signal", signalName(e.signal));
    add("pod_name", e.pod_name);
    add("namespace", e.k8s_namespace);
    add("container_name", e.container_name);
    add("container_image", falcoField(fields, "container.image"));

    const Json *tags = doc.get("tags");
    if (tags && (tags->kind == 'a' || tags->kind == 's')) {
        if (!first)
            falco_unmapped += ",";
        first = false;
        falco_unmapped += "\"tags\":" + (tags->kind == 'a' ? wireJson(*tags) : jsonQuote(tags->text));
    }

    // Preserve the producer's complete field set for investigation. The record
    // is already bounded by IdsSource; this second cap keeps one alert from
    // dominating an OCSF document and the incident payload limit.
    if (fields.kind == 'o') {
        Json output_fields = fields;
        stringifyFalcoCorrelationId(output_fields);
        const std::string raw_fields = wireJson(output_fields);
        if (raw_fields.size() <= 16384) {
            if (!first)
                falco_unmapped += ",";
            falco_unmapped += "\"output_fields\":" + raw_fields;
        } else {
            if (!first)
                falco_unmapped += ",";
            falco_unmapped += "\"output_fields_truncated\":true";
        }
    }
    falco_unmapped += "}";

    const int activity = cls == 1001 ? 2 : cls == 2004 ? 1 : 0;
    return idsEnvelope(e, cls, activity, "falco", "falco", class_fields, "", falco_unmapped);
}
} // namespace

SignalType mapFalcoToSignal(const std::string &rule) {
    const std::string text = lowerCopy(rule);

    if (containsAny(text, {"mcp ipc unix socket", "mcp pipe communication"}))
        return SIG_MCP_IPC;

    if (containsAny(text, {"mcp ai runtime execution", "mcp known framework execution", "mcp package runner execution",
                           "a2a known framework execution"}))
        return SIG_PROC_SPAWN_AI;

    if (containsAny(text, {"a2a agent card file access"}))
        return SIG_A2A_AGENT_CARD_DISCOVERY;

    if (containsAny(text, {"a2a runtime network service"}))
        return SIG_A2A_HTTP;

    if (containsAny(text, {"a2a task message execution"}))
        return SIG_A2A_MESSAGE_SEND;

    if (containsAny(text, {"a2a push notification callback"}))
        return SIG_A2A_PUSH_NOTIFICATION;

    if (containsAny(text, {"a2a artifact exposure pattern"}))
        return SIG_A2A_ARTIFACT_EXFIL;

    if (containsAny(text, {"mcp network client", "mcp external network", "mcp runtime external tls",
                           "mcp container activity"}))
        return SIG_PROC_NET_CLIENT;

    if (containsAny(text, {"mcp tool invocation", "mcp process burst", "mcp repetitive execution",
                           "mcp suspicious parent chain"}))
        return SIG_PROC_BEHAVIOR;

    if (containsAny(text, {"mcp shell execution", "mcp tool abuse command execution"}))
        return SIG_TOOL_ABUSE;

    if (containsAny(text, {"ai agent lateral movement"}))
        return SIG_LATERAL_MOVEMENT;

    if (containsAny(text, {"mcp file access sensitive", "mcp runtime secret discovery", "open sensitive file"}))
        return SIG_SECRET_ACCESS;

    return SIG_UNKNOWN;
}

bool parseFalcoRecord(const std::string &line, const std::string &default_host, const std::string &default_consumer_id,
                      const std::string &default_consumer_name, FalcoObservation &out) {
    out = FalcoObservation{};

    // A supervisor can prepend its own log prefix before the JSON object.
    const auto brace = line.find('{');
    Json root;
    if (brace == std::string::npos || !parseBoundedJson(line.substr(brace), root, 262144, 8192) || root.kind != 'o')
        return false;

    // The legacy Redis shipper wrapped the Falco record as {"message": {...}}.
    // Keep accepting that envelope while file input and current shippers send
    // the record itself.
    const Json *wrapped = root.get("message");
    const Json &doc = wrapped && wrapped->kind == 'o' && !root.get("rule") && !root.get("output") ? *wrapped : root;

    const Json *fields_node = doc.get("output_fields");
    static const Json empty_fields;
    const Json &fields = fields_node ? *fields_node : empty_fields;

    Event &e = out.event;
    e.ts = parseTimeToMillis(idsField(doc, "time"));
    e.observed_ts = eventTimeMillis(0);
    e.ts = eventTimeMillis(e.ts, e.observed_ts);
    e.source = 1;
    e.provider = "falco";
    e.rule = idsField(doc, "rule");
    if (e.rule.empty() && idsField(doc, "output").empty())
        return false;

    e.host_id = idsField(doc, "hostname");
    if (e.host_id.empty())
        e.host_id = idsField(doc, "host_name");
    if (e.host_id.empty())
        e.host_id = default_host;

    const Json &agent = idsChild(doc, "agent");
    e.consumer_id = idsField(doc, "consumer_id");
    if (e.consumer_id.empty())
        e.consumer_id = idsField(agent, "id");
    if (e.consumer_id.empty())
        e.consumer_id = default_consumer_id;
    e.consumer_name = idsField(doc, "consumer_name");
    if (e.consumer_name.empty())
        e.consumer_name = idsField(agent, "name");
    if (e.consumer_name.empty())
        e.consumer_name = default_consumer_name;

    e.src_ip = idsIp(falcoField(fields, "fd.cip"));
    e.dst_ip = idsIp(falcoField(fields, "fd.sip"));
    e.src_port = static_cast<int>(std::max(0L, std::min(65535L, falcoNumber(fields, "fd.cport"))));
    e.dst_port = static_cast<int>(std::max(0L, std::min(65535L, falcoNumber(fields, "fd.sport"))));
    e.protocol = lowerCopy(falcoField(fields, "fd.l4proto"));

    e.container_id = falcoField(fields, "container.id");
    if (e.container_id == "host")
        e.container_id.clear();
    e.container_name = falcoField(fields, "container.name");
    e.pod_id = falcoField(fields, "k8s.pod.uid");
    if (e.pod_id.empty())
        e.pod_id = falcoField(fields, "k8s.pod.id");
    e.pod_name = falcoField(fields, "k8s.pod.name");
    e.k8s_namespace = falcoField(fields, "k8s.ns.name");

    e.process = falcoField(fields, "proc.name");
    e.process_pid = static_cast<int>(std::max(0L, std::min(2147483647L, falcoNumber(fields, "proc.pid"))));
    e.user = falcoField(fields, "user.name");
    e.command = falcoField(fields, "proc.cmdline");
    e.file_path = falcoField(fields, "fd.name");

    e.signal = mapFalcoToSignal(e.rule);
    out.correlate = e.signal != SIG_UNKNOWN;
    const auto hook = falcoField(fields, "agent.hook_event_name");
    const auto file = hook == "FileReadStart" && falcoField(fields, "agent.name") == "langchain" ? langChainReadPath(fields) : "";
    out.class_uid = falcoActivityClass(doc, fields, hook, file);
    if (out.class_uid == 1001) e.file_path = file;
    out.ocsf = falcoOcsfJson(e, doc, fields, out.class_uid, hook);
    return !out.ocsf.empty();
}

bool Falco::processLine(const std::string &line) {
    FalcoObservation observation;
    if (!parseFalcoRecord(line, probe_name, consumerId(), consumerName(), observation))
        return false;

    metricsAdd("events");
    metricsAdd("falco_events");

    if (detection_enabled && observation.correlate)
        enqueueCorrelatorEvent(q_falco_correlator, observation.event, "falco");
    if (LogProcessingEnabled() && !observation.ocsf.empty())
        sk.sendOcsfToLogSinks(observation.ocsf, observation.class_uid, "indef", "falco");
    return true;
}
