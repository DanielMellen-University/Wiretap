#define _POSIX_C_SOURCE 200809L
#include "live.h"

#include <string.h>
#include <time.h>

static void small_udp(const LiveHooks *hooks, uint64_t millis, bool incoming)
{
    uint8_t packet[] = {0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0,
                        192, 0, 2, 1, 198, 51, 100, 11, 0x9c, 0x40, 0, 53, 0, 8, 0, 0};
    if (incoming) {
        uint8_t local[4];
        memcpy(local, packet + 12, sizeof local);
        memcpy(packet + 12, packet + 16, sizeof local);
        memcpy(packet + 16, local, sizeof local);
        packet[20] = 0;
        packet[21] = 53;
        packet[22] = 0x9c;
        packet[23] = 0x40;
    }
    live_deliver(NULL, hooks, millis, packet, (uint32_t)sizeof packet, (uint32_t)sizeof packet, 228);
}

static void large_tcp(const LiveHooks *hooks)
{
    static const char private_test_data[] = "SYNTHETIC-DO-NOT-SHOW";
    uint8_t packet[140] = {0x45, 0, 0, 140, 0, 0, 0, 0, 64, 6, 0, 0,
                           192, 0, 2, 1, 198, 51, 100, 12, 0x9c, 0x40, 1, 0xbb,
                           0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0};
    memcpy(packet + 40, private_test_data, sizeof private_test_data - 1u);
    live_deliver(NULL, hooks, 200, packet, (uint32_t)sizeof packet, (uint32_t)sizeof packet, 228);
}

/* The test executable links no platform socket acquisition. */
const char *filter_fixture_capture(const LiveHooks *hooks)
{
    if (hooks == NULL || hooks->poll == NULL) {
        return "Fixture build cannot open live capture.";
    }
    small_udp(hooks, 100, false);
    large_tcp(hooks);
    for (unsigned tick = 0; tick < 210u; ++tick) {
        const struct timespec delay = {0, 10000000L};
        if (!hooks->poll(hooks->state)) {
            break;
        }
        if (tick == 120u) {
            small_udp(hooks, 1300, true);
        }
        (void)nanosleep(&delay, NULL);
    }
    return NULL;
}
