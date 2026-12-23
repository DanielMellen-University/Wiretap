#include "capture.h"
#include "live.h"
#include <stdio.h>

/* No assert(): keep these checks when CMake builds in Release mode. */
static int verify_capture_and_list(const char *path)
{
    Capture capture;
    Record record;
    FrameList list = {0};
    FrameObservation frame;

    if (capture_open(&capture, path) != NULL) {
        return 1;
    }
    for (uint32_t index = 0; index < FRAME_LIST_CAPACITY + 3u; ++index) {
        const char *error = NULL;
        if (capture_next(&capture, &record, &error) != CAPTURE_NEXT_OK ||
            record.captured != 42 || record.original != index + 42u) {
            capture_close(&capture);
            return 2;
        }
        live_observe(&list, record.data, record.captured, record.original, capture.linktype);
    }
    capture_close(&capture);
    if (list.count != FRAME_LIST_CAPACITY || list.discarded != 3 ||
        frame_list_at(&list, FRAME_LIST_CAPACITY, &frame)) {
        return 3;
    }
    for (size_t index = 0; index < FRAME_LIST_CAPACITY; ++index) {
        if (!frame_list_at(&list, index, &frame) || frame.kind != SUMMARY_UDP || frame.captured_bytes != 42 ||
            frame.original_bytes != index + 45u) {
            return 4;
        }
    }
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        return 5;
    }
    const int result = verify_capture_and_list(argv[1]);
    if (result != 0) {
        fprintf(stderr, "capture/frame-list check failed at step %d\n", result);
    }
    return result;
}
