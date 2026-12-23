#include "conversation_file.h"
#include "capture.h"

#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>

static bool regular_file(const char *path)
{
#if defined(_WIN32)
    struct __stat64 info;
    return _stat64(path, &info) == 0 && (info.st_mode & _S_IFMT) == _S_IFREG;
#else
    struct stat info;
    return stat(path, &info) == 0 && S_ISREG(info.st_mode);
#endif
}

const char *conversation_load(const char *path, ConversationFile *index)
{
    Capture file;
    Record record;
    const char *error;
    uint32_t bytes = 0;
    *index = (ConversationFile){0};
    if (!regular_file(path)) {
        return "Choose an existing regular saved PCAP file.";
    }
    error = capture_open(&file, path);
    if (error != NULL) {
        return error;
    }
    index->events = malloc(CONVERSATION_RECORDS * sizeof index->events[0]);
    if (index->events == NULL) {
        capture_close(&file);
        return "Not enough memory to index the saved capture.";
    }
    index->nanoseconds = file.nanoseconds;
    while (index->scanned < CONVERSATION_RECORDS && bytes < CONVERSATION_BYTES) {
        CaptureNext next = capture_next_bounded(&file, &record, &error, CONVERSATION_BYTES - bytes);
        Packet packet;
        if (next == CAPTURE_NEXT_END) {
            break;
        }
        if (next == CAPTURE_NEXT_ERROR) {
            conversation_close(index);
            break;
        }
        if (next == CAPTURE_NEXT_LIMIT) {
            index->limited = true;
            break;
        }
        ++index->scanned;
        bytes += record.captured;
        packet = packet_decode(record.data, record.captured, file.linktype);
        if (conversation_event(&packet, &index->events[index->count], index->scanned,
                               record.seconds, record.fraction, record.original)) {
            ++index->count;
        }
    }
    if (index->scanned == CONVERSATION_RECORDS || bytes == CONVERSATION_BYTES) {
        index->limited = true;
    }
    capture_close(&file);
    return error;
}

void conversation_close(ConversationFile *index)
{
    free(index->events);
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

bool conversation_read_previews(const char *path, const ConversationFile *index,
                                const ConversationEvent *const *events, size_t count,
                                ConversationText *previews)
{
    Capture file;
    Record record;
    const char *error;
    uint32_t bytes = 0;
    size_t found = 0;
    if (count == 0 || count > CONVERSATION_DISPLAY_ROWS || !regular_file(path) ||
        capture_open(&file, path) != NULL) {
        return false;
    }
    if (file.nanoseconds != index->nanoseconds) {
        capture_close(&file);
        return false;
    }
    for (uint32_t ordinal = 1; ordinal <= index->scanned && found < count; ++ordinal) {
        if (capture_next_bounded(&file, &record, &error, CONVERSATION_BYTES - bytes) != CAPTURE_NEXT_OK) {
            break;
        }
        bytes += record.captured;
        for (size_t i = 0; i < count; ++i) {
            const ConversationEvent *expected = events[i];
            if (expected->ordinal == ordinal) {
                ConversationKey current;
                bool from_a;
                Packet packet = packet_decode(record.data, record.captured, file.linktype);
                if (expected->seconds != record.seconds || expected->fraction != record.fraction ||
                    expected->original != record.original || !conversation_key(&packet, &current, &from_a) ||
                    from_a != expected->from_a || !conversation_equal(&current, &expected->key)) {
                    capture_close(&file);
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
    capture_close(&file);
    return found == count;
}
