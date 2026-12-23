#define _POSIX_C_SOURCE 200809L
#include "live.h"

#include <time.h>

static void udp(const LiveHooks *hooks, uint64_t elapsed, uint8_t last_byte)
{
    /* Documentation-only addresses and a header-only UDP datagram on port 53. */
    uint8_t record[] = {0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0,
                        192, 0, 2, 1, 198, 51, 100, 0, 0, 53, 0x9c, 0x40, 0, 8, 0, 0};
    record[19] = last_byte;
    live_deliver(NULL, hooks, elapsed, record, (uint32_t)sizeof record, (uint32_t)sizeof record, 228);
}

static void tcp(const LiveHooks *hooks, uint64_t elapsed, uint8_t last_byte)
{
    uint8_t record[] = {0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0,
                        192, 0, 2, 1, 198, 51, 100, 0, 0x9c, 0x40, 1, 0xbb,
                        0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0};
    record[19] = last_byte;
    live_deliver(NULL, hooks, elapsed, record, (uint32_t)sizeof record, (uint32_t)sizeof record, 228);
}

const char *filter_fixture_capture(const LiveHooks *hooks)
{
    if (hooks == NULL || hooks->poll == NULL) {
        return "Fixture build cannot open live capture.";
    }
    udp(hooks, 100, 11);
    tcp(hooks, 200, 12);
    for (unsigned tick = 0; tick < 265u; ++tick) {
        const struct timespec delay = {0, 10000000L};
        if (!hooks->poll(hooks->state)) {
            break;
        }
        if (tick == 135u) {
            udp(hooks, 1400, 13);
            tcp(hooks, 1450, 14);
        }
        if (tick == 235u) {
            udp(hooks, 2400, 15);
        }
        (void)nanosleep(&delay, NULL);
    }
    return NULL;
}
