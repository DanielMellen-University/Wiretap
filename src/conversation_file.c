#include "conversation_file.h"
#include "capture.h"

#include <stdlib.h>
#include <sys/stat.h>

static bool regular_file(const char *path)
{
#if defined(_WIN32)
    struct _stat64 info;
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
    while (index->scanned < CONVERSATION_RECORDS) {
        CaptureNext next = capture_next(&file, &record, &error);
        Packet packet;
        if (next == CAPTURE_NEXT_END) {
            break;
        }
        if (next == CAPTURE_NEXT_ERROR) {
            conversation_close(index);
            break;
        }
        if (record.captured > CONVERSATION_BYTES - bytes) {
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
    if (index->scanned == CONVERSATION_RECORDS) {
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
