#ifndef WIRETAP_CONVERSATION_TEXT_H
#define WIRETAP_CONVERSATION_TEXT_H

#include "packet.h"

#define CONVERSATION_PREVIEW_LENGTH 72u

/* A fixed safe projection. No targets, header values, bodies, args or raw controls. */
typedef struct {
    char line[CONVERSATION_PREVIEW_LENGTH];
} ConversationText;

void conversation_text(const Packet *packet, ConversationText *text);

#endif
