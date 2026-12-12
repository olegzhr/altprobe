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

#ifndef ALTPROBE_FALCO_H
#define ALTPROBE_FALCO_H
#include "ids_source.h"
#include "detection.h"

// Falco JSON alert, normalized to the runtime Event and to OCSF Detection
// Finding. Falco is an out-of-band runtime sensor: every alert is exported to
// the SIEM, while only alerts that map to a known runtime/A2A/MCP signal are
// also offered to the correlator.
struct FalcoObservation {
    Event event;
    std::string ocsf;
    int class_uid = 2004;
    bool correlate = false;
};

SignalType mapFalcoToSignal(const std::string &rule);
bool parseFalcoRecord(const std::string &line, const std::string &default_host, const std::string &default_consumer_id,
                      const std::string &default_consumer_name, FalcoObservation &out);

class Falco : public IdsSource {
  public:
    Falco() : IdsSource("falco") {}
    bool processLine(const std::string &line) override;
};

#endif
