#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace keybox::proc {

struct Result {
    std::string out;
    std::string err;
    int exit_code = -1;
    bool timed_out = false;
    bool truncated = false;
    int64_t duration_ms = 0;
};

// Runs a short-lived child process with argv only (never through a shell), capturing bounded
// stdout/stderr and killing the process on timeout. POSIX only.
Result run(const std::string& executable, const std::vector<std::string>& args, int timeout_ms, size_t max_output,
           const std::vector<std::pair<std::string, std::string>>& env = {});

// kubectl executable path: KEYBOX_KUBECTL env override, otherwise "kubectl" from PATH.
std::string kubectl_executable();

} // namespace keybox::proc
