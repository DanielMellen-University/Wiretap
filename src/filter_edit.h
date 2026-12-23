#ifndef WIRETAP_FILTER_EDIT_H
#define WIRETAP_FILTER_EDIT_H

#include "filter.h"
#include "terminal.h"

typedef struct {
    PacketFilter active;
    char applied[FILTER_TEXT_LIMIT + 1];
    char draft[FILTER_TEXT_LIMIT + 1];
    size_t length;
    const char *error;
    bool open;
    bool overflow;
} FilterEditor;

bool filter_edit_key(FilterEditor *edit, TerminalKey key, unsigned char character);
void filter_edit_print(FILE *out, const FilterEditor *edit);

#endif
