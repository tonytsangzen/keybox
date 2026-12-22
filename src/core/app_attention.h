#pragma once

#include <functional>

namespace km::app_attention {

// Registers the native UI shell's attention handler (macOS dock bounce + window activation).
// Passing an empty handler clears it (used when the GUI tears down).
void set_handler(std::function<void()> handler);

// Called from background threads when an MCP request is waiting for user approval.
// Safe to call when no GUI handler is registered (e.g. --no-gui or tests).
void request();

} // namespace km::app_attention
