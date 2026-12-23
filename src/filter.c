#include "filter.h"

#include <string.h>

static bool blank(char ch)
{
    return ch == ' ' || ch == '\t';
}

static bool next_word(const char **text, char word[FILTER_TEXT_LIMIT + 1])
{
    size_t used = 0;
    while (blank(**text)) {
        ++*text;
    }
    while (**text != '\0' && !blank(**text)) {
        word[used++] = **text;
        ++*text;
    }
    word[used] = '\0';
    return used != 0;
}

const char *filter_parse(PacketFilter *filter, const char *text)
{
    PacketFilter candidate = {0};
    char word[FILTER_TEXT_LIMIT + 1];
    if (strlen(text) > FILTER_TEXT_LIMIT) {
        return "The filter is too long.";
    }
    while (next_word(&text, word)) {
        FilterTerm term = {0};
        if (candidate.count == FILTER_TERM_LIMIT) {
            return "Use up to eight filter terms.";
        }
        if (strcmp(word, "tcp") == 0) {
            term.kind = FILTER_TCP;
        } else if (strcmp(word, "udp") == 0) {
            term.kind = FILTER_UDP;
        } else {
            return "That filter term is not recognized.";
        }
        candidate.terms[candidate.count++] = term;
    }
    *filter = candidate;
    return NULL;
}

bool filter_matches(const PacketFilter *filter, const Packet *packet)
{
    for (size_t i = 0; i < filter->count; ++i) {
        const FilterTerm *term = &filter->terms[i];
        uint8_t protocol = term->kind == FILTER_TCP ? 6u : 17u;
        if (packet->family == 0 || packet->ip_protocol != protocol) {
            return false;
        }
    }
    return true;
}
