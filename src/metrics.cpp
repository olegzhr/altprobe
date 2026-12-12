#include "metrics.h"

#include <chrono>
#include <sstream>
#include <thread>

#include "cobject.h"
#include "http_io.h"

namespace {
std::mutex metrics_mutex;
std::map<std::string, long long> counters;
std::map<std::string, long long> gauges;

std::string quote(const std::string &value) {
    std::string out = "\"";
    for (char c : value) {
        switch (c) {
        case '\\':
            out += "\\\\";
            break;
        case '"':
            out += "\\\"";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            out += c;
            break;
        }
    }
    return out + "\"";
}
} // namespace

Metrics metrics;

void metricsAdd(const char *name, long long delta) {
    if (name == nullptr || *name == '\0')
        return;
    std::lock_guard<std::mutex> lock(metrics_mutex);
    counters[name] += delta;
}

void metricsSetGauge(const char *name, long long value) {
    if (name == nullptr || *name == '\0')
        return;
    std::lock_guard<std::mutex> lock(metrics_mutex);
    gauges[name] = value;
}

bool Metrics::Open() {
    if (CObject::metrics_interval_sec <= 0 || !CObject::alertflex_enable) {
        source_status = false;
        return false;
    }
    source_status = true;
    return true;
}

void Metrics::Close() {
    RequestStop();
}

bool Metrics::Go() {
    while (source_status.load()) {
        WaitForStop(std::chrono::seconds(CObject::metrics_interval_sec));
        if (!source_status.load())
            break;
        const std::string body = snapshotJson();
        if (!send(body)) {
            metricsAdd("metrics_send_errors");
        }
    }
    return false;
}

std::string Metrics::snapshotJson() {
    std::map<std::string, long long> sample;
    std::map<std::string, long long> currentGauges;
    {
        std::lock_guard<std::mutex> lock(metrics_mutex);
        sample.swap(counters);
        currentGauges = gauges;
    }
    for (const auto &[name, value] : currentGauges) {
        sample[name] = value;
    }
    if (sample.empty()) {
        sample["events"] = 0;
    }
    if (sample.size() > 64) {
        // The API accepts a bounded flat map. Keep the first 64 names so a
        // future counter cannot turn a heartbeat into a rejected payload.
        while (sample.size() > 64)
            sample.erase(std::prev(sample.end()));
    }

    const auto now =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                    .count();
    const auto uptime =
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started_).count();

    std::ostringstream body;
    body << "{\"schema_version\":1,\"probe_type\":\"altprobe\",\"probe_name\":" << quote(CObject::probe_name)
         << ",\"asset_name\":" << quote(CObject::asset_name)
         << ",\"version\":\"1.0.2\",\"proxy_mode\":" << quote(CObject::proxy_mode)
         << ",\"interval_sec\":" << CObject::metrics_interval_sec << ",\"collected_at\":" << now
         << ",\"uptime_sec\":" << uptime << ",\"metrics\":{";
    bool first = true;
    for (const auto &[name, value] : sample) {
        if (!first)
            body << ',';
        first = false;
        body << quote(name) << ':' << value;
    }
    body << "}}";
    return body.str();
}

bool Metrics::send(const std::string &body) {
    try {
        const std::string &configured = CObject::alertflex_url;
        const bool https = configured.rfind("https://", 0) == 0;
        const bool http = configured.rfind("http://", 0) == 0;
        if (!https && !http) {
            SysLog((char *)"[Metrics] Alertflex URL must start with http:// or https://");
            return false;
        }
        std::string url = configured.substr(https ? 8 : 7);
        const size_t slash = url.find('/');
        std::string hostPart = slash == std::string::npos ? url : url.substr(0, slash);
        std::string basePath = slash == std::string::npos ? "" : url.substr(slash);
        if (!basePath.empty() && basePath.back() == '/')
            basePath.pop_back();
        std::string host = hostPart;
        std::string port = https ? "443" : "80";
        const size_t colon = hostPart.find(':');
        if (colon != std::string::npos) {
            host = hostPart.substr(0, colon);
            port = hostPart.substr(colon + 1);
        }
        const std::string target = basePath + "/metrics";
        const auto response = bounded_http::request(
                https, host, port, target, "POST", body, "Bearer " + CObject::alertflex_key, {}, "application/json",
                std::chrono::seconds(10), [&] { return !source_status.load(); }, 65536, CObject::alertflex_tls_verify,
                CObject::alertflex_tls_ca_file);
        const int status = response.result_int();
        return status == 200 || status == 202;
    } catch (const std::exception &error) {
        SysLog((char *)("[Metrics] send failed: " + std::string(error.what())).c_str());
        return false;
    }
}
