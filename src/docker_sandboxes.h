#pragma once

#include "detection.h"
#include "ids_source.h"
#include <filesystem>
#include <optional>
#include <unordered_set>
#include <vector>

struct DockerSandboxObservation {
    int class_uid = 0;
    std::string ocsf;
    // Only enforced denials and attributed data detections feed the risk engine.
    Event event;
    bool correlate = false;
};

bool parseDockerSandboxAudit(const std::string& line, const std::string& consumer_id,
                             const std::string& consumer_name, DockerSandboxObservation& out);

class DockerSandboxes : public IdsSource {
public:
    DockerSandboxes() : IdsSource("docker_sandboxes") {}
    bool GetConfig(int mode) override;
    bool Open() override;
    bool Go() override;
    bool processLine(const std::string& line) override;

private:
    enum class Delivery { Skip, Sent, Retry };
    Delivery deliver(const std::string& line);
    bool readAuditFile(const std::filesystem::path& path);

    std::filesystem::path directory_, state_file_, active_file_;
    std::vector<std::filesystem::path> ready_;
    std::optional<DockerSandboxObservation> pending_delivery_;
    std::streamoff offset_ = 0;
    std::unordered_set<std::string> completed_;
};
