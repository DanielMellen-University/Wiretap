#include "bandwidth_view.h"
#include "conversation_render.h"

#include <inttypes.h>

static void host_address(FILE *out, const BandwidthAddress *address)
{
    Packet packet = {0};
    packet.family = address->family;
    packet.source_ip = address->bytes;
    packet_print_endpoint(out, &packet, true);
}

static void print_total(FILE *out, size_t i, const BandwidthTotals *total)
{
    fprintf(out, "%zu. %" PRIu64 " B | %" PRIu64 " %s | ",
            i + 1u, total->bytes, total->packets, total->packets == 1u ? "packet" : "packets");
}

void bandwidth_render(FILE *out, const Bandwidth *summary, BandwidthOrder order, size_t limit,
                      const BandwidthLabels *labels)
{
    const BandwidthHost *hosts[BANDWIDTH_RANK_LIMIT];
    const BandwidthConversation *conversations[BANDWIDTH_RANK_LIMIT];
    size_t host_count = bandwidth_top_hosts(summary, order, hosts, limit);
    size_t conversation_count = bandwidth_top_conversations(summary, order, conversations, limit);
    const char *sort = order == BANDWIDTH_PACKETS ? "packets" : "bytes";
    fprintf(out, "Top %s by %s | %zu of %zu\n",
            summary->remote_only ? "remote hosts" : "observed hosts", sort, host_count, summary->host_count);
    for (size_t i = 0; i < host_count; ++i) {
        print_total(out, i, &hosts[i]->total);
        const char *observed = bandwidth_label(labels, &hosts[i]->address);
        host_address(out, &hosts[i]->address);
        if (observed != NULL) {
            fprintf(out, " | observed DNS: %s", observed);
        }
        fputc('\n', out);
    }
    fprintf(out, "Top conversations by %s | %zu of %zu\n", sort,
            conversation_count, summary->conversation_count);
    for (size_t i = 0; i < conversation_count; ++i) {
        print_total(out, i, &conversations[i]->total);
        conversation_endpoints(out, &conversations[i]->key);
    }
}
