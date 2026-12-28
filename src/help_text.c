#include "help_text.h"

typedef struct {
    const char *term;
    const char *definition;
} GlossaryEntry;

static const GlossaryEntry glossary[] = {
    {"IP address", "the number that identifies a device on a network, like a street address for packets"},
    {"port", "a numbered door on a device; one program listens on each port, such as 443 for secure web traffic"},
    {"protocol", "the agreed language two devices use, such as TCP for reliable delivery or UDP for quick messages"},
    {"packet", "one small chunk of network traffic, with a header saying where it came from and where it is going"},
    {"PCAP file", "a saved recording of packets that Wiretap can open later, with no network access"},
    {"interface", "one network connection on this computer, such as Wi-Fi or Ethernet"},
    {"conversation", "all the packets exchanged between the same two endpoints"},
    {"capture", "recording packet headers from an interface for a short, bounded time"},
};

size_t help_glossary_count(void)
{
    return sizeof glossary / sizeof glossary[0];
}

const char *help_glossary_term(size_t index)
{
    return index < help_glossary_count() ? glossary[index].term : "";
}

const char *help_glossary_definition(size_t index)
{
    return index < help_glossary_count() ? glossary[index].definition : "";
}

const char *help_key_bar(HelpView view)
{
    switch (view) {
    case HELP_VIEW_PICKER:
        return "Up/Down select   Enter choose   ? Help   Q Cancel";
    case HELP_VIEW_LIVE:
        return "/ Filter   B Bandwidth   S Sort   W Save   ? Help   Esc Back/Clear   Space Pause   Q Quit";
    case HELP_VIEW_CONVERSATION:
        return "Up/Down select packet   Enter follow   ? Help   Q Quit";
    case HELP_VIEW_CONVERSATION_GROUP:
        return "Up/Down scroll   Space saved text   ? Help   Esc back   Q Quit";
    case HELP_VIEW_DETAIL:
        return "Up/Down select field   n/p or Space next/previous packet   ? Help   Q Quit";
    case HELP_VIEW_BANDWIDTH:
        return "B Bandwidth   S Sort bytes/packets   ? Help   Esc back   Q Quit";
    }
    return "? Help   Q Quit";
}

size_t help_ascii_fallback(const char *input, char *output, size_t capacity)
{
    size_t written = 0;
    if (capacity == 0) {
        return 0;
    }
    for (size_t i = 0; input[i] != '\0'; ++i) {
        unsigned char byte = (unsigned char)input[i];
        char ch;
        if (byte >= 0x80u) {
            /* One '?' per UTF-8 sequence: skip its continuation bytes. */
            while ((unsigned char)input[i + 1] >= 0x80u &&
                   (unsigned char)input[i + 1] < 0xC0u) {
                ++i;
            }
            ch = '?';
        } else if (byte == '\t') {
            ch = ' ';
        } else if (byte >= 32u && byte <= 126u) {
            ch = (char)byte;
        } else {
            ch = '?';
        }
        if (written + 1u < capacity) {
            output[written++] = ch;
        }
    }
    output[written] = '\0';
    return written;
}

size_t help_fit_line(const char *input, char *output, size_t capacity,
                     unsigned width)
{
    size_t length = 0;
    size_t limit;
    if (capacity == 0) {
        return 0;
    }
    while (input[length] != '\0') {
        ++length;
    }
    limit = capacity - 1u;
    if (width != 0 && width < limit) {
        limit = width;
    }
    if (length <= limit) {
        for (size_t i = 0; i < length; ++i) {
            output[i] = input[i];
        }
        output[length] = '\0';
        return length;
    }
    if (limit >= 4u) {
        for (size_t i = 0; i + 3u < limit; ++i) {
            output[i] = input[i];
        }
        output[limit - 3u] = '.';
        output[limit - 2u] = '.';
        output[limit - 1u] = '.';
        output[limit] = '\0';
        return limit;
    }
    for (size_t i = 0; i < limit; ++i) {
        output[i] = input[i];
    }
    output[limit] = '\0';
    return limit;
}
