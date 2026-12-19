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

#include "openshell.h"
#include "metrics.h"
#include "correlator.h"
#include "ids_json.h"
#include "json_wire.h"
#include <charconv>

namespace {
Json* member(Json& value, const std::string& name) {
    if (value.kind != 'o') return nullptr;
    for (auto& [key, child] : value.children)
        if (key == name) return &child;
    return nullptr;
}

void preserveUnmappedField(Json& event, const std::string& name, Json value) {
    auto* unmapped = member(event, "unmapped");
    if (!unmapped) {
        event.children.emplace_back("unmapped", Json{'o'});
        unmapped = &event.children.back().second;
    }
    if (unmapped->kind == 'o' && !unmapped->get(name))
        unmapped->children.emplace_back(name, std::move(value));
}

void normalizeHttpUrl(Json& event) {
    auto* request = member(event, "http_request");
    auto* url = request ? member(*request, "url") : nullptr;
    if (!url || url->kind != 'o') return;

    std::string address = url->string("url_string");
    if (address.empty()) {
        const auto scheme = url->string("scheme");
        auto host = url->string("hostname");
        if (!scheme.empty() && !host.empty()) {
            if (host.front() != '[' && host.find(':') != std::string::npos) host = '[' + host + ']';
            address = scheme + "://" + host;
            const auto* port = url->get("port");
            if (port && port->kind == 'd') address += ':' + port->text;
        }
        address += url->string("path");
        const auto query = url->string("query_string");
        if (!query.empty()) address += '?' + query;
    }

    // All HTTP producers share the existing keyword mapping for this field.
    Json original = std::move(*url);
    *url = Json{'s', std::move(address)};
    preserveUnmappedField(event, "openshell_url", std::move(original));
}

void normalizeHttpEvent(Json& event) {
    normalizeHttpUrl(event);
    auto* message = member(event, "message");
    // The shared HTTP index reserves message for the proxy's parsed body object.
    if (message && message->kind == 's') {
        Json original = std::move(*message);
        *message = Json{};
        preserveUnmappedField(event, "openshell_message", std::move(original));
    }
}

void normalizeConfigRevisions(Json& event) {
    auto* unmapped = member(event, "unmapped");
    if (!unmapped || unmapped->kind != 'o') return;

    // Revision identifiers can exceed a signed long. Use new fields so existing
    // indices with numeric mappings can also accept the normalized records.
    for (const std::string name : {"old_config_revision", "new_config_revision"}) {
        const std::string uid = name + "_uid";
        if (unmapped->get(uid)) continue;
        for (auto& [key, value] : unmapped->children) {
            if (key != name || (value.kind != 'd' && value.kind != 's')) continue;
            key = uid;
            value.kind = 's';
            break;
        }
    }
}
}

bool Openshell::processLine(const std::string& raw) {
    // The supervisor can emit a log prefix before the JSON object.
    const auto brace = raw.find('{');
    Json doc;
    if (brace == std::string::npos || !parseBoundedJson(raw.substr(brace), doc, 8 * 1024 * 1024, 65536) ||
        doc.kind != 'o') return false;

    const auto* type = doc.get("class_uid");
    if (!type || type->kind != 'd') return false;
    int class_uid = 0;
    const auto* end = type->text.data() + type->text.size();
    const auto result = std::from_chars(type->text.data(), end, class_uid);
    if (result.ec != std::errc{} || result.ptr != end || class_uid < 0) return false;

    Event e;
    if (!resolveSensorIdentity(e, doc, consumerId(), consumerName())) return false;
    if (!e.consumer_id.empty()) {
        auto* agent = member(doc, "agent");
        if (!agent) {
            doc.children.emplace_back("agent", Json{'o'});
            agent = &doc.children.back().second;
        }
        if (agent->kind != 'o') return false;
        if (auto* id = member(*agent, "id")) *id = Json{'s', e.consumer_id};
        else agent->children.emplace_back("id", Json{'s', e.consumer_id});
        if (!e.consumer_name.empty() && !agent->get("name"))
            agent->children.emplace_back("name", Json{'s', e.consumer_name});
        if (auto* origin = member(doc, "identity_source")) *origin = Json{'s', e.identity_source};
        else doc.children.emplace_back("identity_source", Json{'s', e.identity_source});
    }
    if (detection_enabled && !e.consumer_id.empty() && class_uid == 4001 && idsNumber(doc, "action_id") == 2) {
        e.ts = idsNumber(doc, "time");
        e.observed_ts = eventTimeMillis(0);
        e.source = 6;
        e.provider = e.policy_engine = "openshell";
        e.policy_action = "deny";
        e.signal = SIG_POLICY_DECISION;
        e.rule = "OpenShell network denied";
        e.dst_ip = idsIp(idsChild(doc, "dst_endpoint").string("ip"));
        if (e.ts > 0) enqueueCorrelatorEvent(q_openshell_correlator, e, "openshell");
    }
    metricsAdd("events"); metricsAdd("sandbox_events");
    if (class_uid == 4002) normalizeHttpEvent(doc);
    if (class_uid == 5019) normalizeConfigRevisions(doc);

    if (LogProcessingEnabled()) {
        sk.sendOcsfToLogSinks(wireJson(doc), class_uid, "indef", "openshell");
    }
    return true;
}
