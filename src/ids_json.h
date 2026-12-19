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

#ifndef ALTPROBE_IDS_JSON_H
#define ALTPROBE_IDS_JSON_H
#include "json_wire.h"
#include "detection.h"
#include "helpers.h"

inline const Json& idsChild(const Json& value, const std::string& key) {
    static const Json empty;
    auto child = value.get(key); return child ? *child : empty;
}
inline long idsNumber(const Json& value, const std::string& key) {
    const auto& child = idsChild(value, key);
    if (child.kind != 'd' && child.kind != 's') return 0;
    try { size_t used = 0; long n = std::stol(child.text, &used); return used == child.text.size() ? n : 0; }
    catch (...) { return 0; }
}
inline std::string idsField(const Json& value, const std::string& key) {
    auto s = value.string(key);
    return s == "<NA>" || s == "<N/A>" || s == "indef" || s == "-" || s == "<nil>" ? "" : s;
}
inline bool resolveSensorIdentity(Event& e, const Json& doc, const std::string& fallback,
                                  const std::string& default_name) {
    const auto& agent = idsChild(doc, "agent");
    // A configured local source is dedicated to one agent. Never silently
    // prefer a record over that binding, including numeric JSON identifiers.
    std::string id;
    auto read = [&](const Json& parent, const char* key) {
        const auto* value = parent.get(key);
        if (!value || value->kind == 'n') return true;
        if (value->kind != 's' && value->kind != 'd') return false;
        const auto& candidate = value->text;
        if (candidate.empty()) return true;
        if (!id.empty() && id != candidate) return false;
        id = candidate;
        return true;
    };
    if (!read(doc, "consumer_id") || !read(agent, "id") ||
        !read(idsChild(doc, "metadata"), "consumer_id")) return false;
    if (!fallback.empty() && !id.empty() && id != fallback) return false;
    e.identity_source = idsField(doc, "identity_source");
    if (!fallback.empty()) {
        id = fallback;
        e.identity_source = "source_config";
    } else if (id.empty()) {
        e.identity_source = "unknown";
    } else if (e.identity_source != "sandbox_mapping" && e.identity_source != "shipper_config") {
        e.identity_source = "record";
    }
    if (!id.empty() && (id.front() == '0' || id.find_first_not_of("0123456789") != std::string::npos ||
        id.size() > 19 || (id.size() == 19 && id > "9223372036854775807"))) return false;
    e.consumer_id = id;
    e.consumer_name = idsField(doc, "consumer_name");
    if (e.consumer_name.empty()) e.consumer_name = idsField(agent, "name");
    if (e.consumer_name.empty() && !id.empty() && id == fallback) e.consumer_name = default_name;
    return true;
}
inline std::string idsIp(const std::string& value) {
    if (!isValidIp(value)) return "";
    boost::system::error_code ec;
    auto address = boost::asio::ip::make_address(value, ec);
    return ec ? "" : address.to_string();
}
inline int idsPort(const Json& value, const std::string& key) {
    long n = idsNumber(value, key); return n > 0 && n <= 65535 ? static_cast<int>(n) : 0;
}
inline std::string idsEndpoint(const std::string& ip, int port) {
    std::string out = "{";
    if (!ip.empty()) out += "\"ip\":" + jsonQuote(ip) + ",";
    return out + "\"port\":" + std::to_string(port) + "}";
}

// OCSF 1.8 class names and categories. The converter, the sink routing and the
// dashboard/index contract all read this one table; do not add a second list.
inline const char* idsClassName(int cls) {
    switch (cls) {
        case 0: return "Base Event";
        case 1001: return "File System Activity";
        case 1007: return "Process Activity";
        case 2002: return "Vulnerability Finding";
        case 2004: return "Detection Finding";
        case 3002: return "Authentication";
        case 4001: return "Network Activity";
        case 4002: return "HTTP Activity";
        case 4003: return "DNS Activity";
        case 4005: return "RDP Activity";
        case 4007: return "SSH Activity";
        case 5019: return "Device Config State Change";
        case 6002: return "Application Lifecycle";
        case 6003: return "API Activity";
        default: return "Unknown";
    }
}
inline int idsCategoryUid(int cls) {
    if (cls == 1001 || cls == 1007) return 1;
    if (cls == 2002 || cls == 2004) return 2;
    if (cls == 3002) return 3;
    if (cls >= 4001 && cls <= 4007) return 4;
    if (cls == 5019) return 5;
    if (cls == 6002 || cls == 6003) return 6;
    return 0;
}
inline const char* idsCategoryName(int uid) {
    switch (uid) {
        case 1: return "System Activity";
        case 2: return "Findings";
        case 3: return "Identity & Access Management";
        case 4: return "Network Activity";
        case 5: return "Discovery";
        case 6: return "Application Activity";
        default: return "Uncategorized";
    }
}

// DNS rcode string from Suricata EVE to the OCSF numeric rcode_id.
inline int idsRcodeId(const std::string& rcode) {
    if (rcode == "NOERROR") return 0;
    if (rcode == "FORMERR") return 1;
    if (rcode == "SERVFAIL") return 2;
    if (rcode == "NXDOMAIN") return 3;
    if (rcode == "NOTIMP") return 4;
    if (rcode == "REFUSED") return 5;
    if (rcode == "YXDOMAIN") return 6;
    if (rcode == "YXRRSET") return 7;
    if (rcode == "NXRRSET") return 8;
    if (rcode == "NOTAUTH") return 9;
    if (rcode == "NOTZONE") return 10;
    return 99;
}

// EVE DNS answers -> OCSF answers[] (dns_answer objects). EVE uses rrtype and
// rdata; OCSF uses type and rdata. Unknown extra fields are intentionally not
// copied so the record validates against the OCSF schema.
inline std::string idsAnswers(const Json& answers) {
    std::string out = "[";
    bool first = true;
    for (const auto& item : answers.children) {
        const Json& a = item.second;
        const std::string rdata = a.string("rdata");
        const std::string type = a.string("rrtype");
        if (rdata.empty() && type.empty()) continue;
        if (!first) out += ",";
        first = false;
        out += "{\"rdata\":" + jsonQuote(rdata);
        if (!type.empty()) out += ",\"type\":" + jsonQuote(type);
        const long ttl = idsNumber(a, "ttl");
        if (ttl > 0) out += ",\"ttl\":" + std::to_string(ttl);
        const std::string cls = a.string("class");
        if (!cls.empty()) out += ",\"class\":" + jsonQuote(cls);
        out += "}";
    }
    return out + "]";
}

inline std::string idsEnvelope(const Event& e, int cls, int activity, const std::string& sensor,
                               const std::string& source_event_type, const std::string& class_fields,
                               const std::string& source_direction = "",
                               const std::string& extra_unmapped = "") {
    const int category = idsCategoryUid(cls);
    std::string agent;
    if (!e.consumer_id.empty() || !e.consumer_name.empty()) {
        agent = ",\"agent\":{\"id\":" + jsonQuote(e.consumer_id) +
            ",\"name\":" + jsonQuote(e.consumer_name) + "}";
    }
    std::string unmapped = ",\"unmapped\":{\"source_event_type\":" + jsonQuote(source_event_type);
    if (!e.identity_source.empty()) unmapped += ",\"identity_source\":" + jsonQuote(e.identity_source);
    if (!source_direction.empty())
        unmapped += ",\"source_direction\":" + jsonQuote(source_direction);
    // Sensor-specific fields stay inside the same unmapped object. Callers pass
    // members without the surrounding braces, for example "falco":{...}.
    if (!extra_unmapped.empty())
        unmapped += "," + extra_unmapped;
    return "{\"class_name\":" + jsonQuote(idsClassName(cls)) +
        ",\"category_name\":" + jsonQuote(idsCategoryName(category)) +
        ",\"class_uid\":" + std::to_string(cls) +
        ",\"category_uid\":" + std::to_string(category) +
        ",\"activity_id\":" + std::to_string(activity) +
        ",\"type_uid\":" + std::to_string(cls * 100 + activity) +
        ",\"time\":" + std::to_string(e.ts) +
        ",\"metadata\":{\"version\":\"1.8.0\",\"log_name\":" +
        jsonQuote(sensor + "_alertflex") + ",\"logged_time\":" + std::to_string(e.observed_ts) +
        ",\"product\":{\"name\":" + jsonQuote(sensor) + ",\"vendor_name\":" + jsonQuote(sensor) +
        "}},\"device\":{\"hostname\":" + jsonQuote(e.host_id) + "},\"src_endpoint\":" +
        idsEndpoint(e.src_ip, e.src_port) + ",\"dst_endpoint\":" + idsEndpoint(e.dst_ip, e.dst_port) +
        agent + unmapped + "}," + class_fields + "}";
}
#endif
