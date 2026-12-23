#ifndef WIRETAP_APP_SUMMARY_H
#define WIRETAP_APP_SUMMARY_H

#include "packet.h"

/* Print only allowlisted metadata from a complete saved packet; no raw bytes. */
bool app_print_summary(FILE *out, const Packet *packet);

#endif
