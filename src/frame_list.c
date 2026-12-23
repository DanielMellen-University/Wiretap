#include "frame_list.h"

void frame_list_push(FrameList *list, FrameObservation frame)
{
    size_t index = (list->head + list->count) % FRAME_LIST_CAPACITY;

    list->frames[index] = frame;
    if (list->count == FRAME_LIST_CAPACITY) {
        list->head = (list->head + 1) % FRAME_LIST_CAPACITY;
        ++list->discarded;
    } else {
        ++list->count;
    }
}

bool frame_list_at(const FrameList *list, size_t index, FrameObservation *frame)
{
    if (index >= list->count) {
        return false;
    }
    *frame = list->frames[(list->head + index) % FRAME_LIST_CAPACITY];
    return true;
}
