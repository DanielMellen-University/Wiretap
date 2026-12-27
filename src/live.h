#ifndef WIRETAP_LIVE_H
#define WIRETAP_LIVE_H

#include "frame_list.h"

#define LIVE_WINDOW_MS 3000
#define LIVE_READ_LIMIT 128u
#define LIVE_FRAME_CAPACITY 65536u
#define LIVE_CONTROL_POLL_MS 50u

#define LIVE_LINUX_PERMISSION "Packet capture needs root or CAP_NET_RAW. " \
    "If you are authorized, run sudo ./build/wiretap to open the picker; " \
    "otherwise use --view-recorded with a saved PCAP."
#define LIVE_WINDOWS_PERMISSION "Packet capture needs an administrator terminal. " \
    "If you are authorized, open Windows Terminal with Run as administrator, " \
    "then run .\\build\\Release\\wiretap.exe from the repository folder. " \
    "Otherwise use --view-recorded with a saved PCAP."

typedef struct {
    void *state;
    bool (*poll)(void *state);
    void (*row)(void *state, uint64_t elapsed_ms, const Packet *packet,
                uint32_t captured, uint32_t original);
    /* Optional: receives the raw frame bytes of each delivered packet. */
    void (*frame)(void *state, const uint8_t *bytes, uint32_t captured,
                  uint32_t original, uint32_t linktype);
} LiveHooks;

void live_deliver(FrameList *list, const LiveHooks *hooks, uint64_t elapsed_ms,
                  const uint8_t *bytes, uint32_t captured, uint32_t original,
                  uint32_t linktype);

#if defined(__linux__)
bool live_linux_deliver(FrameList *list, const LiveHooks *hooks, uint64_t elapsed_ms,
                        const uint8_t *bytes, uint32_t captured, uint32_t original,
                        unsigned interface_type, unsigned packet_type);
#endif
void live_observe(FrameList *list, const uint8_t *bytes, uint32_t captured,
                  uint32_t original, uint32_t linktype);
const char *live_platform_capture(const char *selector, FrameList *list);
const char *live_platform_capture_to(const char *selector, FrameList *list,
                                     const LiveHooks *hooks);

#endif
