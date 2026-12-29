#pragma once

#include <nlohmann/json.hpp>

#include <stdexcept>
#include <string>
#include <utility>

namespace keybox {

class Error : public std::runtime_error {
public:
    Error(std::string code, const std::string& message, int http_status = 400, nlohmann::json details = nlohmann::json())
        : std::runtime_error(message), code(std::move(code)), http_status(http_status), details(std::move(details)) {}

    std::string code;
    int http_status = 400;
    nlohmann::json details;
};

} // namespace keybox
