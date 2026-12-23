#ifndef WIRETAP_LIVE_H
#define WIRETAP_LIVE_H

#include "frame_list.h"

#define LIVE_WINDOW_MS 3000
#define LIVE_READ_LIMIT 128u
#define LIVE_FRAME_CAPACITY 65536u

void live_observe(FrameList *list, const uint8_t *bytes, uint32_t captured,
                  uint32_t original, uint32_t linktype);
const char *live_platform_capture(const char *selector, FrameList *list);

#endif
