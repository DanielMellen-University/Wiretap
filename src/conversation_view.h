#ifndef WIRETAP_CONVERSATION_VIEW_H
#define WIRETAP_CONVERSATION_VIEW_H

#include <stdint.h>

int conversation_view_select(const char *path);
int conversation_view_record(const char *path, uint32_t ordinal);

#endif
