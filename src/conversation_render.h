#ifndef WIRETAP_CONVERSATION_RENDER_H
#define WIRETAP_CONVERSATION_RENDER_H

#include "conversation.h"

void conversation_endpoints(FILE *out, const ConversationKey *key);
void conversation_row(FILE *out, const ConversationEvent *event, bool nanoseconds);

#endif
