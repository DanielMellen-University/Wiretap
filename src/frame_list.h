#ifndef WIRETAP_FRAME_LIST_H
#define WIRETAP_FRAME_LIST_H

#include "summary.h"

#define FRAME_LIST_CAPACITY 64u

typedef struct {
    SummaryKind kind;
    uint32_t captured_bytes;
    uint32_t original_bytes;
} FrameObservation;

typedef struct {
    FrameObservation frames[FRAME_LIST_CAPACITY];
    size_t head;
    size_t count;
    size_t discarded;
} FrameList;

void frame_list_push(FrameList *list, FrameObservation frame);
bool frame_list_at(const FrameList *list, size_t index, FrameObservation *frame);

#endif
