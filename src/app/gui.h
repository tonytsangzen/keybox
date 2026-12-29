#pragma once

#include <string>

namespace keybox {

// Opens a native webview window pointed at the local UI URL. Blocks until closed.
int run_gui(const std::string& url, const std::string& title, int width, int height);

// Asks the GUI window (if any) to close. Safe to call from another thread.
void terminate_gui();

} // namespace keybox
