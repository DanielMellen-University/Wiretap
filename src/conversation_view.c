#include "conversation_view.h"
#include "conversation_file.h"
#include "conversation_render.h"
#include "terminal.h"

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

static size_t visible_rows(unsigned rows)
{
    unsigned available = rows > 7u ? rows - 7u : 1u;
    return available > 14u ? 14u : (size_t)available;
}

static size_t page_start(size_t cursor, size_t rows)
{
    return cursor - cursor % rows;
}

static size_t move_cursor(size_t cursor, size_t count, TerminalKey key)
{
    if (key == KEY_UP && cursor != 0) {
        return cursor - 1u;
    }
    if (key == KEY_DOWN && cursor + 1u < count) {
        return cursor + 1u;
    }
    return cursor;
}

static bool draw_records(const Terminal *terminal, const ConversationFile *index, size_t cursor)
{
    unsigned rows, columns;
    size_t width, first;
    terminal_screen_size(&rows, &columns);
    (void)columns;
    width = visible_rows(rows);
    first = page_start(cursor, width);
    if (!terminal_screen_clear(terminal)) {
        return false;
    }
    printf("Saved packet conversations | %" PRIu32 " scanned%s\n",
           index->scanned, index->limited ? " (scan limit)" : "");
    puts("Up/Down selects a packet. Enter follows it. Q quits.");
    conversation_endpoints(stdout, &index->events[cursor].key);
    for (size_t i = first; i < index->count && i - first < width; ++i) {
        fputs(i == cursor ? "> " : "  ", stdout);
        conversation_row(stdout, &index->events[i], index->nanoseconds);
    }
    return fflush(stdout) == 0;
}

static bool draw_group(const Terminal *terminal, const ConversationFile *index,
                       const ConversationEvent **matches, size_t count, size_t cursor)
{
    unsigned rows, columns;
    size_t width, first;
    terminal_screen_size(&rows, &columns);
    (void)columns;
    width = visible_rows(rows);
    first = page_start(cursor, width);
    if (!terminal_screen_clear(terminal)) {
        return false;
    }
    printf("Following conversation | %zu packets%s\n",
           count, index->limited ? " (scan limit)" : "");
    puts("Up/Down scrolls. Esc returns to the packet list. Q quits.");
    conversation_endpoints(stdout, &matches[0]->key);
    for (size_t i = first; i < count && i - first < width; ++i) {
        fputs(i == cursor ? "> " : "  ", stdout);
        conversation_row(stdout, matches[i], index->nanoseconds);
    }
    return fflush(stdout) == 0;
}

int conversation_view_select(const char *path)
{
    Terminal terminal = {0};
    ConversationFile index;
    size_t cursor = 0;
    size_t group_cursor = 0;
    size_t group_count = 0;
    const ConversationEvent **matches;
    int result = 0;
    const char *error;
    if (!terminal_available()) {
        fputs("Wiretap: --follow needs a terminal. Use --follow-record for plain output.\n", stderr);
        return 2;
    }
    error = conversation_load(path, &index);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    if (index.count == 0) {
        printf("No TCP, UDP, or echo conversation found in %" PRIu32 " scanned records%s.\n",
               index.scanned, index.limited ? " (scan limit)" : "");
        conversation_close(&index);
        return 0;
    }
    matches = malloc(index.count * sizeof matches[0]);
    if (matches == NULL) {
        fputs("Wiretap: Not enough memory to show conversations.\n", stderr);
        conversation_close(&index);
        return 1;
    }
    if (!terminal_start(&terminal) || !terminal_screen_start(&terminal)) {
        fputs("Wiretap: Screen updates unavailable. Use --follow-record for plain output.\n", stderr);
        terminal_stop(&terminal);
        free(matches);
        conversation_close(&index);
        return 2;
    }
    while (group_count != 0 ? draw_group(&terminal, &index, matches, group_count, group_cursor) :
           draw_records(&terminal, &index, cursor)) {
        TerminalKey key;
        do {
            key = terminal_poll(&terminal, 250);
        } while (key == KEY_NONE);
        if (key == KEY_QUIT || (key == KEY_ESCAPE && group_count == 0)) {
            goto done;
        }
        if (group_count != 0) {
            if (key == KEY_ESCAPE) {
                group_count = 0;
            } else {
                group_cursor = move_cursor(group_cursor, group_count, key);
            }
        } else if (key == KEY_ENTER) {
            group_count = conversation_group(index.events, index.count, &index.events[cursor].key,
                                             matches, index.count);
            group_cursor = 0;
        } else {
            cursor = move_cursor(cursor, index.count, key);
        }
    }
    result = 1;
done:
    terminal_stop(&terminal);
    free(matches);
    conversation_close(&index);
    return result;
}
