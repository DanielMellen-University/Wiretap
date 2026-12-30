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

void help_key_bar_print(FILE *out, HelpView view, unsigned width)
{
    char bar[160];
    /* Keep the Help and Quit hints discoverable even when there is no
       room for the descriptive detail-view bar. */
    const char *keys = view == HELP_VIEW_DETAIL && width != 0 && width < 30u
        ? "n/p  ? Help  Q Quit" : help_key_bar(view);
    help_fit_line(keys, bar, sizeof bar, width);
    fprintf(out, "%s\n", bar);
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

/* Word-wrap one paragraph to width columns (80 when width is 0, never
   narrower than 20 so small terminals still get readable lines). */
static void print_wrapped(FILE *out, const char *text, unsigned width)
{
    unsigned limit = width == 0 ? 80u : width;
    unsigned column = 0;
    if (limit < 20u) {
        limit = 20u;
    }
    for (size_t i = 0; text[i] != '\0';) {
        size_t word = 0;
        while (text[i + word] != '\0' && text[i + word] != ' ') {
            ++word;
        }
        if (column != 0 && column + 1u + word > limit) {
            fputc('\n', out);
            column = 0;
        }
        if (column != 0) {
            fputc(' ', out);
            ++column;
        }
        for (size_t j = 0; j < word; ++j) {
            fputc(text[i + j], out);
        }
        column += (unsigned)word;
        i += word;
        while (text[i] == ' ') {
            ++i;
        }
    }
    fputc('\n', out);
}

static void print_lines(FILE *out, const char *const *lines, size_t count,
                        unsigned width)
{
    for (size_t i = 0; i < count; ++i) {
        if (lines[i][0] == '\0') {
            fputc('\n', out);
        } else {
            print_wrapped(out, lines[i], width);
        }
    }
}

void help_print(FILE *out, unsigned width)
{
    static const char *const lines[] = {
        "Wiretap help",
        "",
        "Wiretap explains network traffic in plain English. Saved PCAP files are the main path: opening one never touches the network and needs no administrator access.",
        "",
        "Views and keys",
        "Interface picker: Up and Down choose a network interface, Enter selects it, Q cancels. Selecting an interface does not start capture; you are asked to confirm first.",
        "Live view: / filters rows by protocol, address, or port. B shows bandwidth totals, S sorts them, W asks to save the session when the view closes, Space pauses, Esc goes back or clears the filter, Q quits.",
        "Conversations: Up and Down select a packet, Enter follows its conversation, Space shows limited saved text, Esc returns, Q quits.",
        "Packet detail: Up and Down select a field, n and p or Space move between packets, Q quits.",
        "In every view, ? shows this help and Q quits. While help is open, other keys are paused: press ? or Esc to return first.",
        "",
        "Words you will see",
    };
    print_lines(out, lines, sizeof lines / sizeof lines[0], width);
    for (size_t i = 0; i < help_glossary_count(); ++i) {
        char entry[512];
        size_t used = 0;
        const char *term = help_glossary_term(i);
        const char *definition = help_glossary_definition(i);
        for (size_t j = 0; term[j] != '\0' && used + 1u < sizeof entry; ++j) {
            entry[used++] = term[j];
        }
        if (used + 2u < sizeof entry) {
            entry[used++] = ':';
            entry[used++] = ' ';
        }
        for (size_t j = 0; definition[j] != '\0' && used + 1u < sizeof entry; ++j) {
            entry[used++] = definition[j];
        }
        entry[used] = '\0';
        print_wrapped(out, entry, width);
    }
}

void intro_print(FILE *out, unsigned width)
{
    static const char *const lines[] = {
        "Welcome to Wiretap",
        "",
        "Wiretap shows who your computer is talking to, in plain English, one packet at a time. It is a learning tool, not a full network analyzer.",
        "",
        "The safest way to start is a saved capture file: wiretap demo.pcap opens one with no administrator access and no network activity. Python can make a fake sample with examples/make_demo.py.",
        "",
        "To watch your own traffic, run wiretap with no arguments, pick your Wi-Fi or Ethernet interface with the arrow keys, and confirm you have permission. Capture is short and bounded, headers only, and stops on its own.",
        "",
        "Press ? in any view for help, and Q to quit. Run wiretap --help for every command.",
    };
    print_lines(out, lines, sizeof lines / sizeof lines[0], width);
}

void help_permissions_print(FILE *out, unsigned width)
{
    static const char *const lines[] = {
        "Permissions, in plain English",
        "",
        "Opening a saved PCAP file needs no administrator rights: it is just reading a file you already have.",
        "Watching live traffic is different. Operating systems guard raw packet access, so live capture may ask for administrator permission or fail without it. Wiretap never elevates itself and never changes permissions; if capture is refused, use a saved file instead.",
        "Only capture on networks you own or have permission to observe.",
    };
    print_lines(out, lines, sizeof lines / sizeof lines[0], width);
}
