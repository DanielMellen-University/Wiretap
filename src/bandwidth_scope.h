#ifndef WIRETAP_BANDWIDTH_SCOPE_H
#define WIRETAP_BANDWIDTH_SCOPE_H

#include "bandwidth.h"

/* Read only OS metadata for this already selected local interface. */
bool bandwidth_interface_locals(BandwidthLocals *locals, const char *selector);
bool bandwidth_parse_address(BandwidthAddress *address, const char *input);

#endif
