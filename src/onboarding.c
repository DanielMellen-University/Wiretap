#include "onboarding.h"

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
