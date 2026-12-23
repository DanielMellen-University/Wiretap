#include "conversation_view.h"
#include "conversation_file.h"
#include "conversation_render.h"

#include <inttypes.h>
#include <stdlib.h>

int conversation_view_record(const char *path, uint32_t ordinal)
{
    ConversationFile index;
    const ConversationEvent *selected;
    const ConversationEvent **matches;
    size_t count;
    const char *error = conversation_load(path, &index);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    selected = conversation_record(&index, ordinal);
    if (selected == NULL) {
        if (ordinal > index.scanned) {
            fprintf(stderr, "Wiretap: Packet #%" PRIu32 " is outside the %" PRIu32
                    " scanned records%s.\n", ordinal, index.scanned, index.limited ? " (scan limit)" : "");
        } else {
            fprintf(stderr, "Wiretap: Packet #%" PRIu32 " has no supported conversation.\n", ordinal);
        }
        conversation_close(&index);
        return 1;
    }
    matches = malloc(index.count * sizeof matches[0]);
    if (matches == NULL) {
        fputs("Wiretap: Not enough memory to show this conversation.\n", stderr);
        conversation_close(&index);
        return 1;
    }
    count = conversation_group(index.events, index.count, &selected->key, matches, index.count);
    conversation_endpoints(stdout, &selected->key);
    printf("%zu matching packets from %" PRIu32 " scanned records%s; metadata only.\n",
           count, index.scanned, index.limited ? " (scan limit)" : "");
    for (size_t i = 0; i < count; ++i) {
        conversation_row(stdout, matches[i], index.nanoseconds);
    }
    free(matches);
    conversation_close(&index);
    return fflush(stdout) == 0 ? 0 : 1;
}
