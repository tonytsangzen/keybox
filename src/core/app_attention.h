#pragma once

#include <cstddef>
#include <functional>

namespace keybox::app_attention {

// Registers the native UI shell's attention handler (macOS dock bounce + window activation).
// Passing an empty handler clears it (used when the GUI tears down).
void set_handler(std::function<void()> handler);

// Called from background threads when an MCP request is waiting for user approval.
// Safe to call when no GUI handler is registered (e.g. --no-gui or tests).
void request();

// Native UI shell handler that ensures the main window exists, is visible and is brought to
// the foreground. Used for interactive system-ssh takeover approvals that block the user's
// terminal command (the dialog only exists inside the main window).
void set_focus_handler(std::function<void()> handler);
void request_focus();

// Status-bar pending indicator: handler receives the current number of pending MCP requests.
using PendingCountHandler = std::function<void(size_t pending_count)>;
void set_pending_handler(PendingCountHandler handler);
void update_pending_count(size_t pending_count);

} // namespace keybox::app_attention
