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

#include "collector_config.h"
#include "cobject.h"
#include "config.h"
#include <cassert>
#include <cstdlib>
#include <fstream>
#include <initializer_list>
#include <unistd.h>

int main() {
    std::string error;
    setenv("ALTPROBE_GATEWAY_TYPE", "apisix", 1);
    setenv("SINKS_ALERTFLEX_INCIDENT_ENABLED", "true", 1);
    setenv("SINKS_ALERTFLEX_TIMEOUT_MS", "5000", 1);
    setenv("SINKS_ALERTFLEX_MAX_PENDING", "512", 1);
    setenv("SINKS_ALERTFLEX_ALLOW_HTTP", "false", 1);
    unsetenv("POLICY_ENABLED");
    assert(loadCollectorSettings(2, error));
    assert(CObject::gateway_type == "apisix" && CObject::incident_enabled);
    // Invalid config fails cleanly and cannot partially publish new state.
    setenv("SINKS_ALERTFLEX_TIMEOUT_MS", "5000oops", 1);
    assert(!loadCollectorSettings(2, error));
    assert(CObject::incident_timeout_ms == 5000 && CObject::incident_enabled);
    setenv("SINKS_ALERTFLEX_TIMEOUT_MS", "5000", 1);
    setenv("SINKS_ALERTFLEX_INCIDENT_ENABLED", "typo", 1);
    assert(!loadCollectorSettings(2, error));
    setenv("SINKS_ALERTFLEX_INCIDENT_ENABLED", "true", 1);
    // A formerly combined deployment must move its authz config explicitly.
    setenv("POLICY_ENABLED", "true", 1);
    assert(!loadCollectorSettings(2, error));
    unsetenv("POLICY_ENABLED");
    setenv("ALTPROBE_GATEWAY_TYPE", "unknown", 1);
    assert(!loadCollectorSettings(2, error));
    // Higress, Traefik, Kong and AgentGateway are not supported gateway types: a
    // stale deployment must fail the config check instead of collecting with a
    // meaning the product does not implement anymore.
    for (const char* retired : {"higress", "traefik", "kong", "agentgateway"}) {
        setenv("ALTPROBE_GATEWAY_TYPE", retired, 1);
        assert(!loadCollectorSettings(2, error));
    }
    // Supported gateway types: APISIX and Envoy (including Agent Router).
    for (const char* supported : {"apisix", "envoy"}) {
        setenv("ALTPROBE_GATEWAY_TYPE", supported, 1);
        assert(loadCollectorSettings(2, error));
        assert(CObject::gateway_type == supported);
    }
    setenv("ALTPROBE_GATEWAY_TYPE", "apisix", 1);
    assert(loadCollectorSettings(2, error));

    unsetenv("SINKS_ALERTFLEX_TLS_VERIFY");
    unsetenv("SINKS_OPENSEARCH_TLS_VERIFY");
    unsetenv("SINKS_SPLUNK_TLS_VERIFY");
    unsetenv("SINKS_GRAYLOG_TLS_VERIFY");
    setenv("ALTPROBE_INT_GUARD", "/test/int_guard.yaml", 1);
    setenv("ALTPROBE_SCORING_WEIGHTS", "", 1);
    setenv("ALTPROBE_MODSEC_RULESET", "", 1);
    CObject settings;
    CObject::run_mode = 2;
    setenv("SINKS_AF_URL", "https://collector.example", 1);
    assert(!settings.GetConfig(2));
    unsetenv("SINKS_AF_URL");
    assert(settings.GetConfig(2));
    assert(CObject::alertflex_tls_verify && CObject::opensearch_tls_verify && CObject::splunk_tls_verify && CObject::graylog_tls_verify);
    assert(CObject::int_guard_path == "/test/int_guard.yaml" && CObject::scoring_weights_path.empty());
    assert(CObject::ruleset_path.empty() && !CObject::waf_status);

    // Strict scalar lookup: a mistyped guardrail path must fail the load instead
    // of silently turning into an empty path that disables the control.
    char yaml_path[] = "/tmp/altprobe-config-XXXXXX";
    const int fd = mkstemp(yaml_path);
    assert(fd >= 0);
    auto write_yaml = [&](const char* body) {
        std::ofstream out(yaml_path, std::ios::trunc);
        out << body;
    };
    auto rejected = [&](std::initializer_list<const char*> path) {
        YamlConfig config(yaml_path);
        try { config.getNestedString(path); }
        catch (const std::exception&) { return true; }
        return false;
    };
    write_yaml(
        "guardrails:\n"
        "  int_guard: /etc/altprobe/int_guard.yaml\n"
        "  modsec_ruleset: /etc/altprobe/coreruleset\n"
        "correlator:\n"
        "  scoring_weights: /etc/altprobe/scoring_weights.yaml\n");
    {
        YamlConfig config(yaml_path);
        config.validateSinkNames();
        assert(config.getNestedString({"guardrails", "modsec_ruleset"}) == "/etc/altprobe/coreruleset");
        assert(config.getNestedString({"correlator", "scoring_weights"}) == "/etc/altprobe/scoring_weights.yaml");
        assert(config.getNestedString({"guardrails", "absent"}, "/fallback") == "/fallback");
    }
    for (const char* body : {"sinks:\n  af_url: https://collector.example\n",
                             "sinks:\n  os_types: [OCSF]\n"}) {
        write_yaml(body);
        YamlConfig config(yaml_path);
        bool obsolete = false;
        try { config.validateSinkNames(); }
        catch (const std::runtime_error& error) {
            obsolete = std::string(error.what()).find("obsolete sinks.") != std::string::npos;
        }
        assert(obsolete);
    }
    // Explicitly empty keeps its documented meaning: ModSecurity is disabled.
    write_yaml("guardrails:\n  modsec_ruleset: \"\"\n");
    { YamlConfig config(yaml_path); assert(config.getNestedString({"guardrails", "modsec_ruleset"}).empty()); }
    write_yaml("guardrails:\n  modsec_ruleset:\n");
    { YamlConfig config(yaml_path); assert(config.getNestedString({"guardrails", "modsec_ruleset"}).empty()); }
    // A list, a mapping or a scalar where a section is required is a hard error.
    write_yaml("guardrails:\n  modsec_ruleset: [a, b]\n");
    assert(rejected({"guardrails", "modsec_ruleset"}));
    write_yaml("guardrails:\n  modsec_ruleset:\n    path: /etc/altprobe/coreruleset\n");
    assert(rejected({"guardrails", "modsec_ruleset"}));
    write_yaml("guardrails: /etc/altprobe\n");
    assert(rejected({"guardrails", "modsec_ruleset"}));
    write_yaml("guardrails:\n  int_guard: [a, b]\n");
    assert(rejected({"guardrails", "int_guard"}));
    close(fd);
    unlink(yaml_path);
}
