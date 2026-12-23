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
        char ch = **text;
        word[used++] = ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch;
        ++*text;
    }
    word[used] = '\0';
    return used != 0;
}

static bool read_port(const char *word, uint16_t *port)
{
    uint32_t number = 0;
    size_t digits = 0;
    for (; *word != '\0'; ++word) {
        if (*word < '0' || *word > '9' || ++digits > 5u) {
            return false;
        }
        number = number * 10u + (uint32_t)(*word - '0');
        if (number > 65535u) {
            return false;
        }
    }
    if (digits == 0) {
        return false;
    }
    *port = (uint16_t)number;
    return true;
}

const char *filter_parse(PacketFilter *filter, const char *text)
{
    PacketFilter candidate = {0};
    char word[FILTER_TEXT_LIMIT + 1];
    size_t length = 0;
    for (; length <= FILTER_TEXT_LIMIT && text[length] != '\0'; ++length) {
        unsigned char byte = (unsigned char)text[length];
        if ((byte < 32 && byte != '\t') || byte > 126) {
            return "Use ordinary letters, numbers, and spaces in a filter.";
        }
    }
    if (length > FILTER_TEXT_LIMIT) {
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
        } else if (strcmp(word, "dns") == 0) {
            term.kind = FILTER_DNS;
        } else if (strcmp(word, "icmp") == 0) {
            term.kind = FILTER_ICMP;
        } else if (strcmp(word, "icmpv6") == 0) {
            term.kind = FILTER_ICMPV6;
        } else if (strcmp(word, "ipv4") == 0) {
            term.kind = FILTER_IPV4;
        } else if (strcmp(word, "ipv6") == 0) {
            term.kind = FILTER_IPV6;
        } else if (strcmp(word, "port") == 0) {
            if (!next_word(&text, word) || !read_port(word, &term.port)) {
                return "A port needs a number from 0 to 65535.";
            }
            term.kind = FILTER_PORT;
        } else if (PARSE_ADDRESS(AF_INET, word, term.address) == 1) {
            term.kind = FILTER_IPV4_ADDRESS;
        } else if (PARSE_ADDRESS(AF_INET6, word, term.address) == 1) {
            term.kind = FILTER_IPV6_ADDRESS;
        } else if (strchr(word, '.') != NULL || strchr(word, ':') != NULL) {
            return "That IP address is not valid.";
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
        if (term->kind == FILTER_DNS) {
            if (!packet->has_ports || packet->fragmented || packet->note != NULL ||
                (packet->ip_protocol != 6 && packet->ip_protocol != 17) ||
                (packet->source_port != 53 && packet->destination_port != 53)) {
                return false;
            }
        } else if (term->kind == FILTER_PORT) {
            if (!packet->has_ports ||
                (packet->source_port != term->port && packet->destination_port != term->port)) {
                return false;
            }
        } else if (term->kind == FILTER_IPV4_ADDRESS || term->kind == FILTER_IPV6_ADDRESS) {
            unsigned family = term->kind == FILTER_IPV4_ADDRESS ? 4u : 6u;
            size_t width = family == 4 ? 4u : 16u;
            if (packet->family != family ||
                !((packet->source_ip != NULL && memcmp(term->address, packet->source_ip, width) == 0) ||
                    (packet->destination_ip != NULL &&
                     memcmp(term->address, packet->destination_ip, width) == 0))) {
                return false;
            }
        } else if (term->kind == FILTER_IPV4 || term->kind == FILTER_IPV6) {
            unsigned family = term->kind == FILTER_IPV4 ? 4u : 6u;
            if (packet->family != family) {
                return false;
            }
        } else if (term->kind == FILTER_ICMP || term->kind == FILTER_ICMPV6) {
            bool v6 = packet->family == 6 && packet->ip_protocol == 58;
            bool v4 = packet->family == 4 && packet->ip_protocol == 1;
            if (!v6 && (term->kind == FILTER_ICMPV6 || !v4)) {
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
