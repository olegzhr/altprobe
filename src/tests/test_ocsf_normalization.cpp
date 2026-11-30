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

#include "suricata.h"
#include "ocsf_classes.h"
#include "bounded_json.h"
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
SuricataObservation parse(const std::string& line) {
    SuricataObservation observation;
    expect(parseSuricataRecord(line, "sensor-1", observation), "record must parse");
    Json document;
    expect(parseBoundedJson(observation.ocsf, document) && document.kind == 'o',
           "OCSF output must be one complete JSON object");
    expect(document.get("class_uid") && document.get("class_uid")->kind == 'd' &&
           document.get("class_uid")->text == std::to_string(observation.class_uid),
           "OCSF class_uid must match the sink route");
    return observation;
}
}

int main() {
    // TLS is OCSF 4001 Network Activity with a tls object; 4007 is SSH only.
    auto tls = parse(R"({"timestamp":"2026-11-28T20:00:00.000000+0000","event_type":"tls","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":443,"proto":"TCP","tls":{"sni":"api.anthropic.com","version":"TLS 1.3","subject":"CN=api.anthropic.com","issuerdn":"CN=Lab CA","ja3":{"hash":"ja3hash"}}})");
    expect(tls.class_uid == 4001, "TLS class must be 4001");
    expect(has(tls.ocsf, "\"class_name\":\"Network Activity\""), "TLS class_name");
    expect(has(tls.ocsf, "\"type_uid\":400101"), "TLS type_uid");
    expect(has(tls.ocsf, "\"tls\":{\"sni\":\"api.anthropic.com\""), "TLS sni");
    expect(has(tls.ocsf, "\"certificate\":{\"subject\":\"CN=api.anthropic.com\",\"issuer\":\"CN=Lab CA\"}"), "TLS certificate");
    expect(has(tls.ocsf, "\"source_event_type\":\"tls\""), "TLS source_event_type");
    expect(!has(tls.ocsf, "\"class_uid\":4007"), "TLS must not be SSH");

    auto dns_query = parse(R"({"timestamp":"2026-11-28T20:00:01.000000+0000","event_type":"dns","src_ip":"10.0.0.1","src_port":5353,"dest_ip":"10.0.0.53","dest_port":53,"proto":"UDP","dns":{"type":"query","id":1234,"rrname":"api.openai.com","rrtype":"A"}})");
    expect(dns_query.class_uid == 4003, "DNS query class must be 4003");
    expect(has(dns_query.ocsf, "\"class_name\":\"DNS Activity\""), "DNS class_name");
    expect(has(dns_query.ocsf, "\"type_uid\":400301"), "DNS query type_uid");
    expect(has(dns_query.ocsf, "\"query\":{\"hostname\":\"api.openai.com\",\"type\":\"A\",\"packet_uid\":1234}"), "DNS query fields");
    expect(!has(dns_query.ocsf, "dns_query"), "legacy dns_query field must be gone");

    auto dns_answer = parse(R"({"timestamp":"2026-11-28T20:00:02.000000+0000","event_type":"dns","src_ip":"10.0.0.53","src_port":53,"dest_ip":"10.0.0.1","dest_port":5353,"proto":"UDP","dns":{"type":"answer","id":1234,"rrname":"api.openai.com","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"api.openai.com","rrtype":"A","rdata":"198.51.100.10","ttl":60}]}})");
    expect(dns_answer.class_uid == 4003, "DNS answer class");
    expect(has(dns_answer.ocsf, "\"type_uid\":400302"), "DNS answer type_uid");
    expect(has(dns_answer.ocsf, "\"rcode\":\"NOERROR\",\"rcode_id\":0"), "DNS rcode");
    expect(has(dns_answer.ocsf, "\"answers\":[{\"rdata\":\"198.51.100.10\",\"type\":\"A\",\"ttl\":60}]"), "DNS answers");

    auto flow = parse(R"({"timestamp":"2026-11-28T20:00:03.000000+0000","event_type":"flow","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":443,"proto":"TCP","direction":"to_server","flow_id":777,"flow":{"bytes_toserver":100,"bytes_toclient":200,"pkts_toserver":2,"pkts_toclient":3,"start":"2026-11-28T20:00:00.000000+0000","end":"2026-11-28T20:00:03.000000+0000"}})");
    expect(flow.class_uid == 4001, "flow class must be 4001");
    expect(has(flow.ocsf, "\"activity_id\":6"), "flow activity Traffic");
    expect(has(flow.ocsf, "\"type_uid\":400106"), "flow type_uid");
    expect(has(flow.ocsf, "\"traffic\":{\"bytes\":300,\"packets\":5"), "flow traffic counters");
    expect(has(flow.ocsf, "\"connection_info\":{\"protocol_name\":\"tcp\",\"direction_id\":0,\"uid\":\"777\"}"), "flow connection_info");
    expect(has(flow.ocsf, "\"source_direction\":\"to_server\""), "flow EVE direction");
    expect(!has(flow.ocsf, "connection_info\":{\"bytes\""), "bytes must not live in connection_info");

    auto netflow = parse(R"({"event_type":"netflow","direction":"to_client","flow_id":777,"netflow":{"bytes":200,"pkts":3}})");
    expect(has(netflow.ocsf, "\"direction_id\":0"), "netflow packet direction is not network direction");
    expect(has(netflow.ocsf, "\"source_direction\":\"to_client\""), "netflow EVE direction");

    auto http = parse(R"({"timestamp":"2026-11-28T20:00:04.000000+0000","event_type":"http","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","http":{"http_method":"PATCH","url":"/v1/chat/completions","http_user_agent":"lab","status":200,"hostname":"api.openai.com"}})");
    expect(http.class_uid == 4002, "HTTP class must be 4002");
    expect(has(http.ocsf, "\"activity_id\":9"), "PATCH activity 9");
    expect(has(http.ocsf, "\"type_uid\":400209"), "PATCH type_uid");
    expect(has(http.ocsf, "\"source_event_type\":\"http\""), "HTTP source_event_type");
    expect(!has(http.ocsf, "\"action_id\""), "ordinary HTTP activity has no control action");

    auto alert = parse(R"({"timestamp":"2026-11-28T20:00:05.000000+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":443,"proto":"TCP","alert":{"signature":"AI provider TLS observation api.anthropic.com","signature_id":1010001,"severity":2,"category":"policy-violation"},"tls":{"sni":"api.anthropic.com"}})");
    expect(alert.class_uid == 2004, "alert class must be 2004");
    expect(has(alert.ocsf, "\"class_name\":\"Detection Finding\""), "alert class_name");
    expect(has(alert.ocsf, "\"type_uid\":200401"), "alert type_uid");
    expect(has(alert.ocsf, "\"finding_info\":{\"title\":\"AI provider TLS observation api.anthropic.com\",\"uid\":\"1010001\""), "alert finding_info");
    expect(has(alert.ocsf, "\"severity_id\":3"), "alert severity mapping");
    expect(has(alert.ocsf, "\"action_id\":0"), "missing rule action is unknown");

    auto observed = parse(R"({"event_type":"alert","alert":{"action":"allowed","signature_id":1234},"http":{"http_method":"GET","url":"/status"}})");
    expect(observed.class_uid == 2004 && observed.inspect_http, "HTTP alert still runs HTTP inspection and yields a finding");
    expect(has(observed.ocsf, "\"action_id\":3"), "passive rule action is Observed");

    auto denied = parse(R"({"event_type":"alert","alert":{"action":"blocked","signature_id":1235}})");
    expect(has(denied.ocsf, "\"action_id\":2"), "blocked rule action is Denied");

    expect(std::string(ocsfIndexSuffix(4001)) == "network_activity", "4001 index suffix");
    expect(std::string(ocsfIndexSuffix(4003)) == "dns_activity", "4003 index suffix");
    expect(std::string(ocsfIndexSuffix(4005)) == "rdp_activity", "4005 index suffix");
    expect(std::string(ocsfIndexSuffix(4007)) == "ssh_activity", "4007 index suffix");
    expect(std::string(ocsfIndexSuffix(9999)).empty(), "unknown class must be unmapped");

    std::cout << "PASS OCSF class, activity and field normalization\n";
    return 0;
}
