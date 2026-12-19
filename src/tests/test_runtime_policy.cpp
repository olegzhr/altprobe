#include "suricata.h"
#include "openshell.h"
#include "falco.h"
#include "correlator.h"
#include "gateway_bypass.h"
#include "json_wire.h"
#include <cassert>
#include <ctime>

struct TestSource : Falco { using IdsSource::consumerId; };

int main() {
    setenv("SOURCES_REDIS_HOST", "localhost", 1);
    setenv("SOURCES_FALCO_CONSUMER_ID", "42", 1);
    setenv("SOURCES_FALCO_REDIS", "log_falco", 1);
    TestSource redis;
    assert(redis.GetConfig(2) && redis.consumerId().empty());
    setenv("SOURCES_FALCO_LOG", "/tmp/file.jsonl", 1);
    TestSource file;
    assert(file.GetConfig(2) && file.consumerId() == "42");
    FalcoObservation a, b;
    assert(!parseFalcoRecord(R"({"rule":"x","consumer_id":"43"})", "host", "42", "", a));
    assert(!parseFalcoRecord(R"({"rule":"x","agent":{"id":"42"},"metadata":{"consumer_id":"43"}})", "h", "", "", a));
    assert(parseFalcoRecord(R"({"rule":"x","metadata":{"consumer_id":42}})", "h", "", "", a));
    assert(makeKey(a.event) == "consumer:42");
    assert(parseFalcoRecord(R"({"rule":"x"})", "host-a", "", "", a));
    assert(parseFalcoRecord(R"({"rule":"x"})", "host-b", "", "", b));
    assert(makeKey(a.event) != makeKey(b.event) && a.event.identity_source == "unknown");
    CObject::alertflex_enable = CObject::opensearch_enable = CObject::splunk_enable = CObject::graylog_enable = false;
    CObject::incident_enabled = CObject::detection_enabled = true;
    CObject::project_id = "review";
    CObject::asset_name = "agent-asset";
    CObject::probe_name = "probe";
    incident_ready.store(true);
    Openshell os;
    const auto ts = std::to_string(eventTimeMillis(0));
    assert(!os.processLine(R"({"class_uid":4001,"consumer_id":"43","agent":{"id":"42"}})"));
    assert(os.processLine(R"({"class_uid":4001,"action_id":1,"agent":{"id":"42"},"time":)" + ts + "}"));
    assert(q_openshell_correlator.empty());
    assert(os.processLine(R"({"class_uid":4001,"action_id":2,"agent":{"id":"42"},"time":)" + ts + "}"));
    assert(q_openshell_correlator.read_available() == 1);
    Falco falco;
    assert(falco.processLine(R"({"rule":"policy","source":"coding_agent","verdict":"allow","agent":{"id":"42"}})"));
    const std::string paths = "42|10.1.1.1|192.0.2.1|ai.example";
    setenv("SOURCES_SURICATA_DIRECT_AI_PATHS", paths.c_str(), 1);
    assert(!directAiPath(paths, "43", "10.1.1.1", "192.0.2.1", "ai.example"));
    assert(!directAiPath(paths, "42", "10.1.1.1", "192.0.2.1", "ai.example.net"));
    Suricata suri;
    Correlator corr;
    char date[48];
    auto now = std::time(nullptr);
    std::strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S.000000+0000", std::gmtime(&now));
    const auto prefix = R"({"timestamp":")" + std::string(date) +
        R"(","src_ip":"10.1.1.1","dest_ip":"192.0.2.1","consumer_id":"42",)";
    assert(suri.processLine(prefix + R"("event_type":"http","http":{"hostname":"ai.example","http_method":"GET","url":"/"}})"));
    assert(q_suricata_correlator.empty());
    assert(suri.processLine(prefix + R"("event_type":"tls","tls":{"sni":"ai.example"}})"));
    assert(q_suricata_correlator.read_available() == 1);
    corr.Go();
    IncidentEnvelope env;
    assert(q_finding_incident.pop(env) && q_finding_incident.empty());
    Json doc;
    assert(parseBoundedJson(env.body, doc));
    const auto* md = doc.get("finding")->get("metadata");
    assert(md->string("correlation_uid") == "consumer:42");
    assert(md->string("incident_outcome") == "detected");
    assert(md->get("policy_denials")->text == "1");
    assert(env.body.find("\"advisory_only\":true") != std::string::npos);
    assert(env.body.find("\"policy_engine\":\"openshell\"") != std::string::npos);
    assert(env.body.find("\"policy_engine\":\"prempti\"") != std::string::npos);
}
