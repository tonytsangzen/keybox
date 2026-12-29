#pragma once

#include <string>
#include <vector>

namespace keybox::terminal {

struct SshTarget {
    std::string username;
    std::string hostname;
    int port = 22;
    std::string identity_file; // optional -i path
    std::string jump_spec;     // optional -J value, e.g. "ops@bastion1:2222,ops@bastion2"
    bool disable_proxy = false; // add -o ProxyCommand=none (same-intranet devices skip configured proxy)
    std::string proxy_command;  // optional explicit ProxyCommand (system proxy tunnel)
};

// Builds argv for ssh: ssh [-p PORT] [-i IDENTITY] -l USER HOST
std::vector<std::string> build_ssh_argv(const SshTarget& target);

// POSIX single-line command with safe arguments quoted only when needed.
std::string build_ssh_command(const SshTarget& target);

// POSIX single-quote escaping (also used for wrapper scripts).
std::string shell_quote(const std::string& value);

// The user's login shell from the account database (fallbacks: $SHELL, /bin/sh, cmd.exe).
std::string default_login_shell();

struct LaunchResult {
    bool ok = false;
    std::string method;      // terminal app / emulator name, "cmd" on Windows
    std::string error;
    std::string script_path; // generated launcher script (kept for inspection; cleaned after 24h)
};

// Opens a new terminal window whose default login shell runs `command`.
// macOS: writes a .command script and opens it with `open -a <app>` (override with
// KEYBOX_TERMINAL_APP). Linux: uses $KEYBOX_TERMINAL / $TERMINAL / known emulators.
// Windows: writes a .cmd script and opens it with cmd.exe.
LaunchResult open_ssh_in_terminal(const std::string& command, const std::string& launch_dir);

} // namespace keybox::terminal
