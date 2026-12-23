#include "filter.h"

#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#define PARSE_ADDRESS InetPtonA
#else
#include <arpa/inet.h>
#define PARSE_ADDRESS inet_pton
#endif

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
        } else if (PARSE_ADDRESS(AF_INET, word, term.address) == 1) {
            term.kind = FILTER_IPV4_ADDRESS;
        } else if (PARSE_ADDRESS(AF_INET6, word, term.address) == 1) {
            term.kind = FILTER_IPV6_ADDRESS;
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
        if (term->kind == FILTER_IPV4_ADDRESS || term->kind == FILTER_IPV6_ADDRESS) {
            unsigned family = term->kind == FILTER_IPV4_ADDRESS ? 4u : 6u;
            size_t width = family == 4 ? 4u : 16u;
            if (packet->family != family ||
                !((packet->source_ip != NULL && memcmp(term->address, packet->source_ip, width) == 0) ||
                    (packet->destination_ip != NULL &&
                     memcmp(term->address, packet->destination_ip, width) == 0))) {
                return false;
            }
        } else {
            uint8_t protocol = term->kind == FILTER_TCP ? 6u : 17u;
            if (packet->family == 0 || packet->ip_protocol != protocol) {
                return false;
            }
        }
    }
    return true;
}
