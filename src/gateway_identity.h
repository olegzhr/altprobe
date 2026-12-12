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

#pragma once
#include <string>
// Supported collector gateway types. Agent Router (Envoy AI Gateway) is an Envoy
// data plane and is observed as "envoy". Higress, Traefik and AgentGateway are
// not supported: their telemetry connectors were removed, so a configuration
// that still names them is rejected instead of silently collecting traffic with
// a different meaning.
inline bool isObservedGateway(const std::string& value) {
    return value == "apisix" || value == "envoy" || value == "kong";
}