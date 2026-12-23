#include "live.h"

void live_deliver(FrameList *list, const LiveHooks *hooks, uint64_t elapsed_ms,
                  const uint8_t *bytes, uint32_t captured, uint32_t original,
                  uint32_t linktype)
{
    const Packet packet = packet_decode(bytes, captured, linktype);
    if (list != NULL) {
        const FrameObservation frame = {
            summary_classify(&packet), captured, original
        };
        frame_list_push(list, frame);
    }
    if (hooks != NULL && hooks->row != NULL) {
        hooks->row(hooks->state, elapsed_ms, &packet, captured, original);
    }
}

void live_observe(FrameList *list, const uint8_t *bytes, uint32_t captured,
                  uint32_t original, uint32_t linktype)
{
    live_deliver(list, NULL, 0, bytes, captured, original, linktype);
}

#if defined(WIRETAP_TEST_ONLY) || (!defined(__linux__) && !defined(_WIN32))
const char *live_platform_capture_to(const char *selector, FrameList *list,
                                     const LiveHooks *hooks)
{
    (void)selector;
    (void)list;
    (void)hooks;
#if defined(WIRETAP_TEST_ONLY)
    return "Fixture build cannot open live capture.";
#else
    return "Local capture is available on Linux and Windows only; try an offline PCAP.";
#endif
}

const char *live_platform_capture(const char *selector, FrameList *list)
{
    return live_platform_capture_to(selector, list, NULL);
}
#endif
