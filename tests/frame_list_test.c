#include "capture.h"
#include "frame_list.h"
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
            record.captured != 0 || record.original != index) {
            capture_close(&capture);
            return 2;
        }
        frame_list_push(&list, (FrameObservation){
            SUMMARY_OTHER, record.captured, record.original
        });
    }
    capture_close(&capture);
    if (list.count != FRAME_LIST_CAPACITY || list.discarded != 3 ||
        frame_list_at(&list, FRAME_LIST_CAPACITY, &frame)) {
        return 3;
    }
    for (size_t index = 0; index < FRAME_LIST_CAPACITY; ++index) {
        if (!frame_list_at(&list, index, &frame) || frame.original_bytes != index + 3u) {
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
