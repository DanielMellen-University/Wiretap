#ifndef WIRETAP_APP_SUMMARY_H
#define WIRETAP_APP_SUMMARY_H

#include "packet.h"

enum { APP_DNS_NAME_LENGTH = 254 };
typedef void (*AppSavedDnsAddress)(void *state, unsigned family, const uint8_t *address, const char *name);

/* Only for authorized saved inputs. Callback arguments are borrowed for the call. */
void app_saved_dns_addresses(const Packet *packet, AppSavedDnsAddress answer, void *state);

/* Print only allowlisted metadata from a complete saved packet; no raw bytes. */
bool app_print_summary(FILE *out, const Packet *packet);

#endif
