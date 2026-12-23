#ifndef WIRETAP_CONVERSATION_FILE_H
#define WIRETAP_CONVERSATION_FILE_H

#include "capture.h"
#include "conversation.h"
#include "conversation_text.h"

#define CONVERSATION_RECORDS 4096u
#define CONVERSATION_DISPLAY_ROWS 14u
#define CONVERSATION_BYTES (64u * 1024u * 1024u)

typedef struct {
    ConversationEvent *events;
    size_t count;
    uint32_t scanned;
    bool limited;
    bool nanoseconds;
    bool little_endian;
    uint32_t linktype;
    uint32_t snaplen;
    Capture capture;
} ConversationFile;

/* A bounded prefix of a saved PCAP. No application bytes are retained here. */
const char *conversation_load(const char *path, ConversationFile *index);
const ConversationEvent *conversation_record(const ConversationFile *index, uint32_t ordinal);
bool conversation_read_previews(ConversationFile *index,
                                const ConversationEvent *const *events, size_t count,
                                ConversationText *previews);
void conversation_close(ConversationFile *index);

#endif
