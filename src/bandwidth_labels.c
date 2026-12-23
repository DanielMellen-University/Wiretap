#include "bandwidth_labels.h"

#include <string.h>

static void associate(void *state, unsigned family, const uint8_t *bytes, const char *name)
{
    BandwidthLabels *cache = state;
    BandwidthAddress address;
    size_t size = strlen(name);
    if (size == 0 || size >= APP_DNS_NAME_LENGTH || !bandwidth_address(&address, family, bytes)) {
        return;
    }
    for (size_t i = 0; i < cache->count; ++i) {
        BandwidthLabel *entry = &cache->labels[i];
        if (bandwidth_address_equal(&entry->address, &address)) {
            if (!entry->ambiguous && strcmp(entry->name, name) != 0) {
                entry->ambiguous = true;
                entry->name[0] = '\0';
            }
            return;
        }
    }
    if (cache->count < BANDWIDTH_LABEL_LIMIT) {
        BandwidthLabel *entry = &cache->labels[cache->count++];
        entry->address = address;
        memcpy(entry->name, name, size + 1u);
    }
}

void bandwidth_labels_observe(BandwidthLabels *labels, const Packet *saved_packet)
{
    app_saved_dns_addresses(saved_packet, associate, labels);
}

const char *bandwidth_label(const BandwidthLabels *labels, const BandwidthAddress *address)
{
    if (labels != NULL) {
        for (size_t i = 0; i < labels->count; ++i) {
            const BandwidthLabel *entry = &labels->labels[i];
            if (bandwidth_address_equal(&entry->address, address)) {
                return entry->ambiguous ? NULL : entry->name;
            }
        }
    }
    return NULL;
}
