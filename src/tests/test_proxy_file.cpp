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

#include "proxy.h"
#include "helpers.h"
#include "logs.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>

int main() {
    CObject::probe_name = "probe";
    CObject::alertflex_url = "http://collector.internal:8080/api/v1";
    CObject::opensearch_url = "";
    CObject::waf_status = CObject::ext_guard_enabled = false;
    Proxy proxy("proxy", "PROXY");
    for (const std::string host : {"application", "collector.internal:8080"}) {
        proxy.ClearRecords(); proxy.file_record.clear();
        std::string record = "{\"request_uri\":\"/api/v1/orders\",\"request_method\":\"GET\",\"http_host\":\"" + host + "\"}";
        std::strcpy(proxy.file_payload, record.c_str());
        assert(proxy.ParsJson(1) == 1);
    }
    proxy.fp = std::tmpfile(); assert(proxy.fp);
    std::string record = "{\"request_uri\":\"/mcp\",\"request_method\":\"POST\",\"request_body\":\"" +
            escapeJsonString(std::string(4096, '\\')) + "\",\"response_body\":\"" +
            escapeJsonString(std::string(8192, '\\')) + "\"}\n";
    std::fwrite(record.data(), 1, record.size(), proxy.fp); std::rewind(proxy.fp);
    assert(proxy.ReadFile() == 1 && proxy.file_record == record);
    assert(proxy.ParsJson(1) == 1);
    assert(proxy.ReadFile() == 0);
    // An incomplete tail must not be parsed or lost between polls.
    const std::string partial = "{\"request_uri\":\"/tail\"";
    auto position = std::ftell(proxy.fp);
    std::fwrite(partial.data(), 1, partial.size(), proxy.fp); std::fflush(proxy.fp);
    std::fseek(proxy.fp, position, SEEK_SET);
    assert(proxy.ReadFile() == 0);
    position = std::ftell(proxy.fp);
    std::fwrite("}\n", 1, 2, proxy.fp); std::fflush(proxy.fp); std::fseek(proxy.fp, position, SEEK_SET);
    assert(proxy.ReadFile() == 1 && proxy.file_record == partial + "}\n");
    // Oversized input is dropped once; the next valid record survives.
    position = std::ftell(proxy.fp);
    std::string oversized(Proxy::MAX_FILE_RECORD_BYTES + 10, 'x'); oversized += "\n{}\n";
    std::fwrite(oversized.data(), 1, oversized.size(), proxy.fp); std::fflush(proxy.fp);
    std::fseek(proxy.fp, position, SEEK_SET);
    int result = proxy.ReadFile(); if (!result) result = proxy.ReadFile();
    assert(result == 1 && proxy.file_record == "{}\n");
    std::fclose(proxy.fp); proxy.fp = nullptr;
    CObject::alertflex_enable=true; CObject::opensearch_enable=false;
    CObject::detection_enabled=false; CObject::trace_enabled=false;
    for (const auto& gateway : {"apisix", "envoy", "kong"}) {
        proxy.ClearRecords(); proxy.ResetStream();
        const std::string origin=std::string(gateway)+":gateway-1";
        proxy.file_record="{\"request_uri\":\"/test-api/status\",\"request_method\":\"GET\","
            "\"remote_addr\":\"10.1.1.1\",\"request_id\":\"request-1\",\"gateway_origin_id\":\""+origin+"\"}";
        assert(proxy.ParsJson(1)==1);
        proxy.CreateLogRecord();
        ApiCounterEvent observation;
        assert(q_api_counters_proxy.pop(observation));
        assert(observation.gateway_origin_id==origin && observation.observation_id=="request-1");
    }
    // A request refused as unknown_endpoint never reaches the upstream, so the
    // gateway verdict is the only evidence of the attempt. That is the shadow
    // API/MCP case and must raise the signal.
    proxy.ClearRecords(); proxy.ResetStream();
    proxy.file_record = "{\"request_uri\":\"/shadow/api/v9/export\",\"request_method\":\"POST\","
                        "\"remote_addr\":\"10.1.1.1\",\"request_id\":\"request-2\","
                        "\"gateway_origin_id\":\"apisix:gateway-1\",\"status\":403,"
                        "\"decision\":\"deny\",\"reason_code\":\"endpoint_unknown\","
                        "\"reason\":\"unknown_endpoint\",\"policy_revision\":\"0123456789abcdef\"}";
    assert(proxy.ParsJson(1) == 1);
    Event shadow = proxy.buildEventFromProxy(proxy.ctx);
    assert(shadow.signal == SIG_SHADOW_API);
    assert(shadow.policy_reason_code == "endpoint_unknown" && shadow.policy_decision == "deny");
    assert(shadow.policy_revision == "0123456789abcdef" && shadow.status == 403);

    // A probe that could not decide is an outage, not a finding.
    proxy.ClearRecords(); proxy.ResetStream();
    proxy.file_record = "{\"request_uri\":\"/shadow/api/v9/export\",\"request_method\":\"POST\","
                        "\"request_id\":\"request-3\",\"status\":503,\"decision\":\"error\","
                        "\"reason_code\":\"availability\",\"reason\":\"policy_unavailable\"}";
    assert(proxy.ParsJson(1) == 1);
    Event outage = proxy.buildEventFromProxy(proxy.ctx);
    assert(outage.signal != SIG_SHADOW_API && outage.policy_decision == "error");

    // A route without the verifier is "not evaluated", never "allowed".
    proxy.ClearRecords(); proxy.ResetStream();
    proxy.file_record = "{\"request_uri\":\"/plain\",\"request_method\":\"GET\",\"request_id\":\"request-4\"}";
    assert(proxy.ParsJson(1) == 1);
    Event plain = proxy.buildEventFromProxy(proxy.ctx);
    assert(plain.policy_decision.empty() && plain.policy_reason_code.empty() && plain.signal != SIG_SHADOW_API);

    // Envoy refuses before the upstream, so it publishes the verdict on the
    // response headers; the request-header pair stays empty.
    proxy.ClearRecords(); proxy.ResetStream();
    proxy.file_record = "{\"request_uri\":\"/shadow/v1/x\",\"request_method\":\"POST\","
                        "\"request_id\":\"request-5\",\"status\":403,"
                        "\"decision_response\":\"deny\",\"reason_code_response\":\"endpoint_unknown\","
                        "\"reason_response\":\"unknown_endpoint\",\"policy_revision_response\":\"abc123\"}";
    assert(proxy.ParsJson(1) == 1);
    Event envoyShadow = proxy.buildEventFromProxy(proxy.ctx);
    assert(envoyShadow.signal == SIG_SHADOW_API);
    assert(envoyShadow.policy_reason_code == "endpoint_unknown" &&
           envoyShadow.policy_revision == "abc123");

    std::cout << "PASS spoofed Host, long JSON lines, partial tails and oversized recovery\n";
}
