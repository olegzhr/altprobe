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

#ifndef EXT_GUARD_H
#define EXT_GUARD_H

#include "source.h"
#include "http.h"
#include "detection.h"
#include <deque>
#include <memory>
#include <mutex>

struct ExtGuardConfig {
    bool enabled = false, inspect_request = true, inspect_response = true;
    bool tls_verify = true;
    std::string provider = "ollama", url = "http://127.0.0.1:11434", model,
        format = "qwen3guard", config_id, ca_file;
    int timeout_ms = 10000, max_body_bytes = 16384, queue_size = 128;
};

// Pure helpers shared by the worker and native regression tests.
std::string extGuardPayload(const ExtGuardConfig&, const std::string& request,
                               const std::string& response, bool response_check);
ExtGuardMatch parseExtGuardVerdict(const std::string& content, const std::string& format);
ExtGuardMatch parseGuardNemoVerdict(const std::string& response);
void mergeExtGuardVerdict(Event& event, const ExtGuardMatch& verdict);
// Copy the fields Inspect keeps from a parsed verdict. Kept separate so the
// regression test can prove the confirmed rail survives the copy.
void applyParsedExtGuardVerdict(ExtGuardMatch& target, const ExtGuardMatch& parsed);

struct ExtGuardDirections {
    // -1 keeps the probe configuration; 0 and 1 are profile decisions.
    int request = -1;
    int response = -1;
    bool active() const { return request != 0 || response != 0; }
};

struct ExtGuardSelection {
    ExtGuardDirections nemo, ollama;
    bool internal = true;
    bool modsec = true;
    bool managed = false;
    std::string degraded;
};

ExtGuardSelection guardSelectionFor(const Http& http);
void appendDegradedStage(std::string& stages, const std::string& stage);
// Each provider has its own worker and bounded queue shared by the sensors.
class ExtGuard : public Source {
public:
    explicit ExtGuard(const char* provider);
    bool GetConfig(int mode) override;
    bool GetConfig(int mode, const std::string& yaml_file);
    bool Enabled() const { return config_.enabled; }
    bool Available() const { return accepting_.load(); }
    bool SupportsResponse() const { return config_.format != "binary_verdict"; }
    bool Open() override;
    void Close() override;
    bool Go() override;
    void Submit(const Http& http, const std::string& sensor);
private:
    friend void submitExtGuard(const Http& http, const std::string& sensor,
        const ExtGuardSelection& selection);

    struct Correlation {
        std::mutex mutex;
        // Strongest signal already accepted per inspected direction
        // (0 = request, 1 = response); SIG_UNKNOWN means the slot is free.
        SignalType submitted[2] = {SIG_UNKNOWN, SIG_UNKNOWN};
    };
    struct Job {
        Http http; std::string sensor; size_t request_size, response_size;
        GuardMatch request_guard, response_guard;
        SignalType request_signal = SIG_UNKNOWN, response_signal = SIG_UNKNOWN;
        std::shared_ptr<Correlation> correlation;
        // Selection of a content-check profile; defaults keep the probe configuration.
        int inspect_request = -1, inspect_response = -1;
        bool managed = false;
        std::string degraded;
    };
    ExtGuardConfig config_;
    std::string host_, port_, endpoint_, endpoint_url_;
    unsigned port_number_ = 0;
    bool https_ = false;
    std::atomic<bool> accepting_{false};
    std::mutex queue_mutex_;
    std::deque<Job> queue_;
    unsigned long dropped_ = 0;
    bool OwnRequest(const Http& http) const;
    void Submit(const Http& http, const std::string& sensor, std::shared_ptr<Correlation> correlation,
        const ExtGuardDirections& directions, const ExtGuardSelection& selection);
    void Inspect(const Job& job, bool response_check);
};
extern ExtGuard ollamaGuard, nemoGuard;


void submitExtGuard(const Http& http, const std::string& sensor,
    const ExtGuardSelection& selection = {});
#endif
