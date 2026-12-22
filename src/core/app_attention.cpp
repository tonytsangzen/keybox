#include "app_attention.h"

#include <mutex>
#include <utility>

namespace km::app_attention {
namespace {

std::mutex g_mu;
std::function<void()> g_handler;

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

} // namespace km::app_attention
