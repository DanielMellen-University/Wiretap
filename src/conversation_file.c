#include "conversation_file.h"

#include <stdlib.h>

const char *conversation_load(const char *path, ConversationFile *index)
{
    Capture *file = &index->capture;
    Record record;
    const char *error;
    uint32_t bytes = 0;
    *index = (ConversationFile){0};
    error = capture_open_saved(file, path);
    if (error != NULL) {
        return error;
    }
    index->events = malloc(CONVERSATION_RECORDS * sizeof index->events[0]);
    if (index->events == NULL) {
        capture_close(file);
        return "Not enough memory to index the saved capture.";
    }
    index->nanoseconds = file->nanoseconds;
    index->little_endian = file->little_endian;
    index->linktype = file->linktype;
    index->snaplen = file->snaplen;
    while (index->scanned < CONVERSATION_RECORDS && bytes < CONVERSATION_BYTES) {
        CaptureNext next = capture_next_bounded(file, &record, &error, CONVERSATION_BYTES - bytes);
        Packet packet;
        if (next == CAPTURE_NEXT_END) {
            break;
        }
        if (next == CAPTURE_NEXT_ERROR) {
            conversation_close(index);
            return error;
        }
        if (next == CAPTURE_NEXT_LIMIT) {
            index->limited = true;
            break;
        }
        ++index->scanned;
        bytes += record.captured;
        packet = packet_decode(record.data, record.captured, file->linktype);
        if (conversation_event(&packet, &index->events[index->count], index->scanned,
                               record.seconds, record.fraction, record.original)) {
            ++index->count;
        }
    }
    if (index->scanned == CONVERSATION_RECORDS || bytes == CONVERSATION_BYTES) {
        index->limited = true;
    }
    capture_discard_bytes(file);
    return NULL;
}

void conversation_close(ConversationFile *index)
{
    free(index->events);
    capture_close(&index->capture);
    *index = (ConversationFile){0};
}

const ConversationEvent *conversation_record(const ConversationFile *index, uint32_t ordinal)
{
    size_t first = 0;
    size_t last = index->count;
    while (first < last) {
        size_t middle = first + (last - first) / 2u;
        uint32_t candidate = index->events[middle].ordinal;
        if (candidate < ordinal) {
            first = middle + 1u;
        } else if (candidate > ordinal) {
            last = middle;
        } else {
            return &index->events[middle];
        }
    }
    return NULL;
}

bool conversation_read_previews(ConversationFile *index,
                                const ConversationEvent *const *events, size_t count,
                                ConversationText *previews)
{
    Capture *file = &index->capture;
    Record record;
    const char *error;
    uint32_t bytes = 0;
    size_t found = 0;
    if (count == 0 || count > CONVERSATION_DISPLAY_ROWS || capture_reset(file) != NULL ||
        file->nanoseconds != index->nanoseconds || file->little_endian != index->little_endian ||
        file->linktype != index->linktype || file->snaplen != index->snaplen) {
        return false;
    }
    for (uint32_t ordinal = 1; ordinal <= index->scanned && found < count &&
         bytes < CONVERSATION_BYTES; ++ordinal) {
        if (capture_next_bounded(file, &record, &error, CONVERSATION_BYTES - bytes) != CAPTURE_NEXT_OK) {
            break;
        }
        bytes += record.captured;
        for (size_t i = 0; i < count; ++i) {
            const ConversationEvent *expected = events[i];
            if (expected->ordinal == ordinal) {
                ConversationKey current;
                bool from_a;
                Packet packet = packet_decode(record.data, record.captured, file->linktype);
                if (expected->seconds != record.seconds || expected->fraction != record.fraction ||
                    expected->original != record.original || !conversation_key(&packet, &current, &from_a) ||
                    from_a != expected->from_a || !conversation_equal(&current, &expected->key)) {
                    capture_discard_bytes(file);
                    return false;
                }
                previews[i].line[0] = '\0';
                if (record.captured == record.original) {
                    conversation_text(&packet, &previews[i]);
                }
                ++found;
                break;
            }
        }
    }
    capture_discard_bytes(file);
    return found == count;
}
