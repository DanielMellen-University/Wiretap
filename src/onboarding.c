#include "onboarding.h"

#include <string.h>

void onboarding_intro(FILE *out)
{
    fputs("Welcome to Wiretap\n"
          "\n"
          "Wiretap helps you understand what was sent and received.\n"
          "A packet is one small piece of the data.\n"
          "\n"
          "Start with a saved PCAP file. No admin rights or live capture are needed.\n"
          "  wiretap open sample.pcap\n"
          "  wiretap --view-recorded sample.pcap\n"
          "\n"
          "Live capture is separate. Choose an interface you are allowed to observe\n"
          "and confirm permission before it starts. The operating system may deny it;\n"
          "you can still open saved files without changing permissions.\n"
          "\n"
          "Showing this guide does not start capture.\n", out);
}

void onboarding_keys(FILE *out, unsigned columns, const char *wide, const char *compact)
{
    size_t room = columns > 1u ? columns - 1u : 0u;
    const char *keys = strlen(wide) <= room ? wide : compact;
    size_t length = strlen(keys);
    if (length > room) {
        length = room;
    }
    (void)fwrite(keys, 1u, length, out);
    fputc('\n', out);
}
