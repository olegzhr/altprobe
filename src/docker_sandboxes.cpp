#include "docker_sandboxes.h"
#include "bounded_json.h"
#include "helpers.h"
#include "json_wire.h"
#include "metrics.h"
#include "config.h"
#include "correlator.h"

#include <arpa/inet.h>
#include <algorithm>
#include <charconv>
#include <fstream>
#include <limits>

namespace {
constexpr size_t maxRecord = 262144;
namespace fs = std::filesystem;

void text(Json& target, const char* key, const std::string& value) {
    if (!value.empty()) target.children.emplace_back(key, Json{'s', value});
}

void number(Json& target, const char* key, uint64_t value) {
    target.children.emplace_back(key, Json{'d', std::to_string(value)});
}

void copyText(Json& target, const Json& source, std::initializer_list<const char*> names) {
    for (const auto* key : names) text(target, key, source.string(key));
}

std::string value(const Json* source, const char* key) {
    return source ? source->string(key) : "";
}

int portNumber(const Json* source, const char* key) {
    const auto* port = source ? source->get(key) : nullptr;
    if (!port || (port->kind != 'd' && port->kind != 's')) return 0;
    int result = 0;
    const auto end = port->text.data() + port->text.size();
    const auto parsed = std::from_chars(port->text.data(), end, result);
    return parsed.ec == std::errc{} && parsed.ptr == end && result > 0 && result <= 65535 ? result : 0;
}

std::string portlessResource(const std::string& resource) {
    if (!resource.empty() && resource.front() == '[') {
        const auto close = resource.find(']');
        if (close != std::string::npos) return resource.substr(1, close - 1);
    }
    const auto colon = resource.find(':');
    return colon == resource.rfind(':') ? resource.substr(0, colon) : resource;
}

int httpActivity(const std::string& method) {
    static const std::vector<std::string> methods{
        "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT", "TRACE", "PATCH"
    };
    const auto it = std::find(methods.begin(), methods.end(), method);
    return it == methods.end() ? (method.empty() ? 0 : 99) : int(it - methods.begin()) + 1;
}

bool finalizedName(const std::string& name) {
    return name.size() > 12 && name.rfind("audit-", 0) == 0 &&
           name.compare(name.size() - 6, 6, ".jsonl") == 0 &&
           name.find_first_of("\r\n/\\") == std::string::npos;
}

std::string joinedStrings(const Json* array, const char* separator = "; ") {
    if (!array || array->kind != 'a') return "";
    std::string out;
    for (const auto& item : array->children) {
        if (item.second.kind != 's' || item.second.text.empty()) continue;
        if (!out.empty()) out += separator;
        out += item.second.text;
    }
    return out;
}

std::string piiEntities(const Json* payload) {
    const Json* entities = payload ? payload->get("entities") : nullptr;
    if (!entities || entities->kind != 'a') return "";
    std::string out;
    for (const auto& item : entities->children) {
        const auto& entity = item.second;
        if (entity.kind != 'o') continue;
        const auto type = entity.string("type");
        if (type.empty()) continue;
        const auto* count = entity.get("count");
        if (!out.empty()) out += "; ";
        out += type;
        if (count && (count->kind == 'd' || count->kind == 's')) out += ":" + count->text;
    }
    return out;
}

std::string setting(int mode, const char* env, const char* yaml) {
    if (mode == 2) {
        const char* setting = std::getenv(env);
        return setting ? setting : "";
    }
    return YamlConfig().getString("sources", yaml);
}
}

bool parseDockerSandboxAudit(const std::string& line, const std::string& consumer_id,
                             const std::string& consumer_name, DockerSandboxObservation& out) {
    Json source;
    if (!parseBoundedJson(line, source) || source.kind != 'o') return false;
    const auto id = source.string("audit_event_id");
    const auto action = source.string("action_type");
    const auto resource = source.string("resource_id");
    const auto decision = source.string("decision");
    const auto mode = source.string("enforcement_mode");
    const auto policy_source = source.string("policy_source");
    // Audit-only evaluation carries a decision even when Docker takes no action.
    // Organization governance can be off while local or system policy applies.
    const bool blocked = decision == "AUDIT_DECISION_DENY" &&
        (mode == "enforce" || (mode == "off" && (policy_source == "local" || policy_source == "system")));
    const auto time = parseTimeToMillis(source.string("timestamp"));
    if (id.empty() || action.empty() || source.string("schema_version").empty() ||
        time == 0 || time > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;

    Json doc{'o'}, metadata{'o'}, product{'o'}, details{'o'}, unmapped{'o'};
    text(product, "vendor_name", "Docker");
    text(product, "name", "Docker Sandboxes");
    text(product, "version", source.string("app_version"));
    text(metadata, "uid", id);
    text(metadata, "version", "1.8.0");
    metadata.children.emplace_back("product", std::move(product));
    doc.children.emplace_back("metadata", std::move(metadata));
    number(doc, "time", time);
    // Denials and data detections are actionable; approvals are context.
    int severity = 1;
    if (blocked || action == "pii_detection") severity = 3;
    else if (decision.rfind("AUDIT_DECISION_APPROVAL", 0) == 0) severity = 2;
    number(doc, "severity_id", severity);
    copyText(details, source, {"schema_version", "sandbox_id", "audit_session_id", "agent", "category",
                              "action_type", "decision", "enforcement_mode", "resource_id", "policy_id",
                              "policy_rule", "policy_type", "policy_source", "policy_denial_code", "os"});
    text(details, "deny_reason", joinedStrings(source.get("deny_reason")));
    if (const auto* approval = source.get("approval")) {
        Json selected{'o'};
        copyText(selected, *approval, {"approval_request_id", "grant_scope", "context_digest"});
        text(selected, "reason_codes", joinedStrings(approval->get("reason_codes")));
        if (!selected.children.empty()) details.children.emplace_back("approval", std::move(selected));
    }
    if (blocked) {
        details.children.emplace_back("policy_blocked", Json{'b', "true"});
        number(doc, "status_id", 2);
    } else if (decision == "AUDIT_DECISION_ALLOW") {
        number(doc, "status_id", 1);
    } else {
        number(doc, "status_id", 0);
    }
    if (!consumer_id.empty()) {
        Json agent{'o'};
        text(agent, "id", consumer_id);
        text(agent, "name", consumer_name);
        doc.children.emplace_back("agent", std::move(agent));
    }
    if (!source.string("hostname").empty()) {
        Json device{'o'};
        text(device, "hostname", source.string("hostname"));
        doc.children.emplace_back("device", std::move(device));
    }

    int cls = 0;
    int activity = 0;
    if (action == "network_egress" || action == "network_egress_execution" || action == "http_request") {
        const bool http = action == "http_request";
        const auto* payload = source.get(action);
        auto host = value(payload, http ? "host" : "destination_host");
        if (host.empty()) host = portlessResource(resource);
        const auto port = portNumber(payload, http ? "port" : "destination_port");
        Json endpoint{'o'};
        in_addr ipv4{};
        in6_addr ipv6{};
        const bool ip = inet_pton(AF_INET, host.c_str(), &ipv4) == 1 ||
                        inet_pton(AF_INET6, host.c_str(), &ipv6) == 1;
        text(endpoint, ip ? "ip" : "hostname", host);
        if (port) number(endpoint, "port", port);
        doc.children.emplace_back("dst_endpoint", std::move(endpoint));
        if (http) {
            cls = 4002;
            auto method = value(payload, "method");
            if (method.rfind("HTTP_METHOD_", 0) == 0) method.erase(0, 12);
            activity = httpActivity(method);
            Json request{'o'};
            text(request, "http_method", method);
            auto path = value(payload, "path");
            path = path.substr(0, path.find_first_of("?#"));
            // The common Altprobe HTTP index uses a keyword URL, including for OpenShell.
            text(request, "url", path);
            doc.children.emplace_back("http_request", std::move(request));
            text(details, "resource_id", resource.empty() ? host : "");
        } else {
            cls = 4001;
            Json connection{'o'};
            text(connection, "protocol_name", value(payload, "protocol"));
            if (!connection.children.empty()) doc.children.emplace_back("connection_info", std::move(connection));
        }
    } else if (action == "session") {
        cls = 6002;
        Json app{'o'};
        text(app, "name", "Docker Sandboxes");
        doc.children.emplace_back("app", std::move(app));
        const auto kind = value(source.get("session"), "event_type");
        text(details, "session_event_type", kind);
    } else if (action == "policy_sync" || action == "policy_action") {
        cls = 5019;
    } else if (action == "tool_invocation" || action == "tool_execution" ||
               action == "resource_read" || action == "resource_read_execution" ||
               action == "server_registration" || action == "prompt" || action == "prompt_execution") {
        cls = 6003;
        if (action == "resource_read" || action == "resource_read_execution") activity = 2;
        if (action == "server_registration") activity = 1;
        Json api{'o'}, service{'o'};
        text(api, "operation", action);
        text(service, "name", "Docker Sandboxes MCP");
        api.children.emplace_back("service", std::move(service));
        doc.children.emplace_back("api", std::move(api));
    } else if (action == "pii_detection") {
        cls = 2004;
        Json finding{'o'};
        text(finding, "uid", id);
        text(finding, "title", "Docker Sandboxes data detection");
        doc.children.emplace_back("finding_info", std::move(finding));
        text(details, "pii_entities", piiEntities(source.get("pii_detection")));
    }

    number(doc, "category_uid", cls / 1000);
    number(doc, "class_uid", cls);
    number(doc, "activity_id", activity);
    number(doc, "type_uid", cls * 100 + activity);
    if (cls == 4001 || cls == 4002 || cls == 6003) {
        Json endpoint{'o'};
        text(endpoint, "uid", source.string("sandbox_id"));
        if (!endpoint.children.empty()) doc.children.emplace_back("src_endpoint", std::move(endpoint));
    }
    Event& event = out.event;
    event.ts = static_cast<long>(time);
    event.observed_ts = eventTimeMillis(0);
    event.source = 6; // docker_sandboxes audit
    event.provider = "docker_sandboxes";
    event.host_id = normalizeIdentity(source.string("hostname"));
    event.sandbox_id = normalizeIdentity(source.string("sandbox_id"));
    event.consumer_id = normalizeIdentity(consumer_id);
    event.consumer_name = consumer_name;
    event.rule = source.string("policy_rule");
    if (event.rule.empty()) event.rule = action;
    event.policy_reason_code = source.string("policy_denial_code");
    event.policy_reason = joinedStrings(source.get("deny_reason"));
    event.policy_decision = decision == "AUDIT_DECISION_DENY" ? "deny"
                          : decision == "AUDIT_DECISION_ALLOW" ? "allow" : "";
    const auto* payload = source.get(action);
    if (payload) {
        event.dst_port = portNumber(payload, action == "http_request" ? "port" : "destination_port");
        auto host = value(payload, action == "http_request" ? "host" : "destination_host");
        if (host.empty()) host = portlessResource(resource);
        in_addr ipv4{};
        in6_addr ipv6{};
        if (inet_pton(AF_INET, host.c_str(), &ipv4) == 1 || inet_pton(AF_INET6, host.c_str(), &ipv6) == 1)
            event.dst_ip = host;
        if (action == "http_request") {
            auto method = value(payload, "method");
            if (method.rfind("HTTP_METHOD_", 0) == 0) method.erase(0, 12);
            event.http_method = method;
            auto path = value(payload, "path");
            event.url = path.substr(0, path.find_first_of("?#"));
        }
    }
    const bool identified = !event.consumer_id.empty() || (!event.sandbox_id.empty() && !event.host_id.empty());
    out.correlate = identified && (blocked || action == "pii_detection");
    if (blocked) {
        event.signal = SIG_POLICY_DENY;
    } else if (action == "pii_detection") {
        event.signal = SIG_CORPORATE_DATA_CONTEXT;
    }

    text(unmapped, "source_event_type", "docker_sandboxes");
    unmapped.children.emplace_back("docker_sandboxes", std::move(details));
    doc.children.emplace_back("unmapped", std::move(unmapped));
    out.class_uid = cls;
    out.ocsf = wireJson(doc);
    return true;
}

bool DockerSandboxes::GetConfig(int mode) {
    if (!IdsSource::GetConfig(mode)) return false;
    directory_ = setting(mode, "SOURCES_DOCKER_SANDBOXES_DIR", "docker_sandboxes_dir");
    state_file_ = setting(mode, "SOURCES_DOCKER_SANDBOXES_STATE", "docker_sandboxes_state");
    const auto log = setting(mode, "SOURCES_DOCKER_SANDBOXES_LOG", "docker_sandboxes_log");
    const auto redis = setting(mode, "SOURCES_DOCKER_SANDBOXES_REDIS", "docker_sandboxes_redis");
    if (int(!directory_.empty()) + int(!log.empty()) + int(!redis.empty()) > 1) {
        SysLog((char*)"[Docker Sandboxes] Configure one of directory, log or Redis");
        return false;
    }
    if (directory_.empty()) return true;
    if (state_file_.empty()) state_file_ = "/var/lib/altprobe/docker-sandboxes.done";
    source_status = true;
    return true;
}

bool DockerSandboxes::Open() {
    if (directory_.empty()) return IdsSource::Open();
    std::error_code error;
    const auto parent = state_file_.parent_path();
    if (!parent.empty()) fs::create_directories(parent, error);
    if (error || !std::ofstream(state_file_, std::ios::app)) {
        SysLog((char*)"[Docker Sandboxes] Cannot open the audit checkpoint");
        return false;
    }
    std::ifstream saved(state_file_);
    std::string name;
    while (std::getline(saved, name))
        if (finalizedName(name)) completed_.insert(name);
    return saved.eof() && !saved.bad();
}

DockerSandboxes::Delivery DockerSandboxes::deliver(const std::string& line) {
    if (!pending_delivery_) {
        DockerSandboxObservation parsed;
        if (!parseDockerSandboxAudit(line, consumerId(), consumerName(), parsed)) {
            metricsAdd("docker_sandboxes_invalid");
            return Delivery::Skip;
        }
        // Make one correlation attempt per input record independently of sink I/O.
        if (detection_enabled && parsed.correlate)
            enqueueCorrelatorEvent(q_docker_sandboxes_correlator, parsed.event, "docker_sandboxes");
        pending_delivery_ = std::move(parsed);
    }
    const auto& observation = *pending_delivery_;
    if (LogProcessingEnabled() &&
        !sk.sendOcsfToLogSinks(observation.ocsf, observation.class_uid, "indef", "docker_sandboxes")) {
        metricsAdd("docker_sandboxes_delivery_errors");
        return Delivery::Retry;
    }
    pending_delivery_.reset();
    metricsAdd("events");
    metricsAdd("sandbox_events");
    return Delivery::Sent;
}

bool DockerSandboxes::processLine(const std::string& line) {
    return deliver(line) == Delivery::Sent;
}

bool DockerSandboxes::readAuditFile(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input.seekg(offset_)) return false;
    std::string buffer(maxRecord + 2, '\0');
    while (source_status) {
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (input.bad()) return false;
        if (input.fail() && !input.eof()) {
            input.clear();
            input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            metricsAdd("docker_sandboxes_invalid");
        } else if (input.gcount() > 0) {
            const auto length = static_cast<size_t>(input.gcount()) - (input.eof() ? 0 : 1);
            if (deliver(std::string(buffer.data(), length)) == Delivery::Retry) return false;
        }
        if (input.bad()) return false;
        if (input.eof()) {
            input.clear();
            offset_ = input.tellg();
            break;
        }
        offset_ = input.tellg();
    }
    if (!source_status) return false;
    const auto name = path.filename().string();
    std::ofstream state(state_file_, std::ios::app);
    if (!(state << '\n' << name << '\n' << std::flush)) return false;
    completed_.insert(name);
    return true;
}

bool DockerSandboxes::Go() {
    if (!source_status) return false;
    if (!detection_enabled && !opensearch_enable && !splunk_enable && !graylog_enable) {
        WaitForStop(std::chrono::milliseconds(500));
        return source_status;
    }
    if (directory_.empty()) {
        if (!pending_delivery_) return IdsSource::Go();
        if (deliver({}) == Delivery::Retry) WaitForStop(std::chrono::milliseconds(500));
        return source_status;
    }
    if (active_file_.empty() && ready_.empty()) {
        std::error_code error;
        fs::directory_iterator entries(directory_, error), end;
        for (; !error && entries != end; entries.increment(error)) {
            const auto& path = entries->path();
            const auto name = path.filename().string();
            std::error_code stat_error;
            if (finalizedName(name) && !completed_.count(name) &&
                fs::is_regular_file(entries->symlink_status(stat_error))) ready_.push_back(path);
        }
        std::sort(ready_.rbegin(), ready_.rend());
    }
    if (active_file_.empty() && !ready_.empty()) {
        active_file_ = ready_.back();
        ready_.pop_back();
    }
    if (!active_file_.empty() && readAuditFile(active_file_)) {
        active_file_.clear();
        offset_ = 0;
    } else {
        std::error_code error;
        if (!active_file_.empty() && !fs::exists(active_file_, error) && !error) {
            active_file_.clear();
            offset_ = 0;
            pending_delivery_.reset();
        }
        WaitForStop(std::chrono::milliseconds(500));
    }
    return source_status;
}
