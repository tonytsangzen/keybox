#include "app_attention.h"

#include <atomic>
#include <mutex>
#include <utility>

namespace keybox::app_attention {
namespace {

std::mutex g_mu;
std::function<void()> g_handler;
std::function<void()> g_focus_handler;
std::function<void(size_t)> g_pending_handler;
std::atomic<long long> g_last_pending{-1};

} // namespace

void set_handler(std::function<void()> handler) {
    std::lock_guard<std::mutex> lk(g_mu);
    g_handler = std::move(handler);
}

void request() {
    std::function<void()> handler;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        handler = g_handler;
    }
    if (handler) handler();
}

void set_focus_handler(std::function<void()> handler) {
    std::lock_guard<std::mutex> lk(g_mu);
    g_focus_handler = std::move(handler);
}

void request_focus() {
    std::function<void()> handler;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        handler = g_focus_handler;
    }
    if (handler) handler();
}

void set_pending_handler(PendingCountHandler handler) {
    size_t initial = 0;
    bool has_initial = false;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_pending_handler = std::move(handler);
        const long long last = g_last_pending.load();
        if (g_pending_handler && last >= 0) {
            initial = static_cast<size_t>(last);
            has_initial = true;
        }
    }
    // Call outside the lock so the handler can safely query or update state.
    if (has_initial) {
        PendingCountHandler copy;
        {
            std::lock_guard<std::mutex> lk(g_mu);
            copy = g_pending_handler;
        }
        if (copy) copy(initial);
    }
}

void update_pending_count(size_t pending_count) {
    g_last_pending.store(static_cast<long long>(pending_count));
    PendingCountHandler handler;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        handler = g_pending_handler;
    }
    if (handler) handler(pending_count);
}

} // namespace keybox::app_attention
