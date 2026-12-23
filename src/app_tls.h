#ifndef WIRETAP_APP_TLS_H
#define WIRETAP_APP_TLS_H

#include "packet.h"

/* Recognize visible ClientHello metadata; never decrypt or reassemble. */
bool tls_print_summary(FILE *out, const uint8_t *data, size_t length);

#endif
