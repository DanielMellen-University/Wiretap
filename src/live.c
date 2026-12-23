#include "live.h"

void live_observe(FrameList *list, const uint8_t *bytes, uint32_t captured,
                  uint32_t original, uint32_t linktype)
{
    const Packet packet = packet_decode(bytes, captured, linktype);
    const FrameObservation frame = {
        summary_classify(&packet), captured, original
    };

    frame_list_push(list, frame);
}

#if defined(WIRETAP_TEST_ONLY) || (!defined(__linux__) && !defined(_WIN32))
const char *live_platform_capture(const char *selector, FrameList *list)
{
    (void)selector;
    (void)list;
    return "Local capture is available on Linux and Windows only; try an offline PCAP.";
}
#endif
