#pragma once

#include <stdexcept>
#include <string>
#include <utility>

namespace km {

class Error : public std::runtime_error {
public:
    Error(std::string code, const std::string& message, int http_status = 400)
        : std::runtime_error(message), code(std::move(code)), http_status(http_status) {}

    std::string code;
    int http_status = 400;
};

} // namespace km
