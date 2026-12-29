#pragma once

#include <cstddef>
#include <string_view>

namespace keybox::assets {

struct Asset {
    std::string_view path;
    const unsigned char* data;
    size_t size;
    const char* content_type;
};

// Looks up an embedded asset by path (leading slash optional).
const Asset* find(std::string_view path);

// Same as find(), but falls back to index.html for extension-less SPA routes.
const Asset* find_or_spa(std::string_view path);

bool has_assets();

} // namespace keybox::assets
