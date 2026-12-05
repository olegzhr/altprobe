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

#ifndef CONFIG_H
#define CONFIG_H

#include <yaml-cpp/yaml.h>
#include <initializer_list>
#include <stdexcept>
#include <string>
#include <vector>
#include <sstream>
#include <iostream>
#include "main.h"

class YamlConfig {
private:
    YAML::Node root;
    std::string filename;
    
public:
    YamlConfig(const std::string& config_file = CONFIG_FILE) : filename(config_file) {
        try {
            root = YAML::LoadFile(filename);
        } catch (const YAML::Exception& e) {
            std::cerr << "Error loading config file '" << filename << "': " << e.what() << std::endl;
        } catch (...) {
            std::cerr << "Unknown error loading config file '" << filename << "'" << std::endl;
        }
    }
    
    // Get string value with default
    std::string getString(const std::string& section, const std::string& key, 
                          const std::string& default_value = "") {
        try {
            if (root[section] && root[section][key]) {
                return root[section][key].as<std::string>();
            }
        } catch (const YAML::Exception& e) {
            std::cerr << "Error reading '" << section << "." << key << "': " << e.what() << std::endl;
        }
        return default_value;
    }

    // Strict scalar lookup. A wrong node type is a configuration error, not an
    // empty value: silently turning a mistyped guardrail path into an empty one
    // would disable the control without a trace. An absent key or an explicit
    // null still yields the default, so an intentionally empty value keeps its
    // documented meaning.
    std::string getNestedString(std::initializer_list<const char*> path, const std::string& default_value = "") const {
        if (path.size() == 0) return default_value;
        YAML::Node node = root;
        std::string prefix;
        size_t index = 0;
        const size_t last = path.size() - 1;
        for (const auto* key : path) {
            if (!node.IsMap())
                throw std::runtime_error("config: '" + prefix + "' must be a mapping");
            const auto child = static_cast<const YAML::Node&>(node)[key];
            if (!child || child.IsNull()) return default_value;
            if (index == last) {
                if (!child.IsScalar())
                    throw std::runtime_error("config: '" + prefix + key + "' must be a scalar value");
                return child.as<std::string>();
            }
            if (!child.IsMap())
                throw std::runtime_error("config: '" + prefix + key + "' must be a mapping");
            node.reset(child);
            prefix += std::string(key) + '.';
            ++index;
        }
        return default_value;
    }
    
    // Get a scalar or YAML sequence as a comma-separated list.
    std::vector<std::string> getStringList(const std::string& section, const std::string& key,
                                          const std::string& default_value = "") {
        std::vector<std::string> values;
        try {
            if (root[section] && root[section][key]) {
                const auto& node = root[section][key];
                if (node.IsSequence()) {
                    for (const auto& item : node) values.push_back(item.as<std::string>());
                } else {
                    std::stringstream stream(node.as<std::string>()); std::string part;
                    while (std::getline(stream, part, ',')) values.push_back(part);
                }
                return values;
            }
        } catch (const YAML::Exception& e) {
            std::cerr << "Error reading '" << section << "." << key << "': " << e.what() << std::endl;
        }
        std::stringstream stream(default_value); std::string part;
        while (std::getline(stream, part, ',')) values.push_back(part);
        return values;
    }

    int getIntStrict(const std::string& section, const std::string& key, int default_value) {
        if (!root[section] || !root[section][key]) return default_value;
        return root[section][key].as<int>();
    }

    // Get integer value with default
    int getInt(const std::string& section, const std::string& key, int default_value = 0) {
        try {
            if (root[section] && root[section][key]) {
                return root[section][key].as<int>();
            }
        } catch (const YAML::Exception& e) {
            std::cerr << "Error reading '" << section << "." << key << "': " << e.what() << std::endl;
        }
        return default_value;
    }
    
    // Get boolean value from string ("true"/"false")
    bool getBool(const std::string& section, const std::string& key, bool default_value = false) {
        try {
            if (root[section] && root[section][key]) {
                std::string value = root[section][key].as<std::string>();
                return (value == "true" || value == "yes" || value == "1");
            }
        } catch (const YAML::Exception& e) {
            std::cerr << "Error reading '" << section << "." << key << "': " << e.what() << std::endl;
        }
        return default_value;
    }
    // Security switches must reject malformed values instead of using a permissive default.
    bool getBoolStrict(const std::string& section, const std::string& key, bool default_value = false) {
        if (!root[section] || !root[section][key]) return default_value;
        return root[section][key].as<bool>();
    }

    // sinks.alertflex holds Alertflex-specific delivery settings.
    std::string getAlertflexString(const std::string& key, const std::string& default_value = "") {
        try {
            YAML::Node alertflex = root["sinks"]["alertflex"];
            if (alertflex && alertflex[key]) return alertflex[key].as<std::string>();
        } catch (const YAML::Exception& e) {
            std::cerr << "Error reading 'sinks.alertflex." << key << "': " << e.what() << std::endl;
        }
        return default_value;
    }

    // Fail explicitly when dpkg preserved a config that uses retired sink keys.
    void validateSinkNames() const {
        const auto sinks = root["sinks"];
        if (!sinks || !sinks.IsMap()) return;
        for (const auto& entry : sinks) {
            if (!entry.first.IsScalar()) continue;
            const auto key = entry.first.Scalar();
            if (key.rfind("af_", 0) == 0 || key.rfind("os_", 0) == 0)
                throw std::runtime_error("config: obsolete sinks." + key +
                    "; migrate af_* to alertflex_* and os_* to opensearch_* (see README)");
        }
    }

    // Check if config was loaded successfully.
    bool isValid() const {
        return root.IsDefined() && root.IsMap();
    }
};

#endif /* CONFIG_H */
