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

#ifndef ALTPROBE_OCSF_CLASSES_H
#define ALTPROBE_OCSF_CLASSES_H

// One OCSF class -> one OpenSearch index suffix. This is the routing contract
// shared by the sink and the tests; converters must not invent their own
// class-name spellings. An unknown class returns an empty suffix and is
// indexed under -unmapped rather than being dropped.
inline const char* ocsfIndexSuffix(int cls) {
    switch (cls) {
        case 0: return "base_event";
        case 1001: return "file_activity";
        case 1007: return "process_activity";
        case 2002: return "vulnerability_finding";
        case 2004: return "detection_finding";
        case 3002: return "authentication";
        case 4001: return "network_activity";
        case 4002: return "http_activity";
        case 4003: return "dns_activity";
        case 4005: return "rdp_activity";
        case 4007: return "ssh_activity";
        case 5019: return "device_config_state_change";
        case 6002: return "application_lifecycle";
        case 6003: return "api_activity";
        default: return "";
    }
}

#endif
