#include "conversation_view.h"
#include "conversation_file.h"
#include "conversation_render.h"
#include "terminal.h"
#include "help_text.h"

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
    printf("%zu matching %s from %" PRIu32 " scanned records%s; metadata only.\n",
           count, count == 1 ? "packet" : "packets", index.scanned, index.limited ? " (scan limit)" : "");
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
    return available > CONVERSATION_DISPLAY_ROWS ? CONVERSATION_DISPLAY_ROWS : (size_t)available;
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
    width = visible_rows(rows);
    first = page_start(cursor, width);
    if (!terminal_screen_clear(terminal)) {
        return false;
    }
    printf("Saved packet conversations | %" PRIu32 " scanned%s\n",
           index->scanned, index->limited ? " (scan limit)" : "");
    conversation_endpoints(stdout, &index->events[cursor].key);
    for (size_t i = first; i < index->count && i - first < width; ++i) {
        fputs(i == cursor ? "> " : "  ", stdout);
        conversation_row(stdout, &index->events[i], index->nanoseconds);
    }
    help_key_bar_print(stdout, HELP_VIEW_CONVERSATION, columns);
    return fflush(stdout) == 0;
}

static bool draw_group(const Terminal *terminal, ConversationFile *index,
                       const ConversationEvent **matches, size_t count, size_t cursor,
                       bool show_text)
{
    unsigned rows, columns;
    size_t width, first, page_count;
    ConversationText previews[CONVERSATION_DISPLAY_ROWS];
    bool have_previews = false;
    terminal_screen_size(&rows, &columns);
    width = visible_rows(rows);
    if (show_text && width > 1) {
        width /= 2u;
    }
    first = page_start(cursor, width);
    page_count = count - first < width ? count - first : width;
    if (show_text) {
        have_previews = conversation_read_previews(index, matches + first, page_count, previews);
    }
    if (!terminal_screen_clear(terminal)) {
        return false;
    }
    printf("Following conversation | %zu packets%s\n",
           count, index->limited ? " (scan limit)" : "");
    if (show_text && !have_previews) {
        puts("Saved text unavailable: the file could not be reread or its records changed.");
    }
    conversation_endpoints(stdout, &matches[0]->key);
    for (size_t offset = 0; offset < page_count; ++offset) {
        size_t i = first + offset;
        fputs(i == cursor ? "> " : "  ", stdout);
        conversation_row(stdout, matches[i], index->nanoseconds);
        if (have_previews && previews[offset].line[0] != '\0' && columns > 5u) {
            unsigned available = columns - 4u;
            if (available > CONVERSATION_PREVIEW_LENGTH) {
                available = CONVERSATION_PREVIEW_LENGTH;
            }
            printf("    %.*s\n", (int)available, previews[offset].line);
        }
    }
    help_key_bar_print(stdout, HELP_VIEW_CONVERSATION_GROUP, columns);
    return fflush(stdout) == 0;
}

static bool draw_help(const Terminal *terminal)
{
    unsigned rows, columns;
    terminal_screen_size(&rows, &columns);
    (void)rows;
    if (!terminal_screen_clear(terminal)) {
        return false;
    }
    help_print(stdout, columns);
    help_key_bar_print(stdout, HELP_VIEW_CONVERSATION, columns);
    return fflush(stdout) == 0;
}

int conversation_view_select(const char *path)
{
    Terminal terminal = {0};
    ConversationFile index;
    size_t cursor = 0;
    size_t group_cursor = 0;
    size_t group_count = 0;
    bool show_text = false;
    bool show_help = false;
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
    while (show_help ? draw_help(&terminal) :
           group_count != 0 ? draw_group(&terminal, &index, matches, group_count, group_cursor, show_text) :
           draw_records(&terminal, &index, cursor)) {
        TerminalKey key;
        do {
            key = terminal_poll(&terminal, 250);
        } while (key == KEY_NONE);
        if (key == KEY_HELP) {
            show_help = !show_help;
            continue;
        }
        if (key == KEY_ESCAPE && show_help) {
            show_help = false;
            continue;
        }
        if (show_help && key != KEY_QUIT) {
            /* Help is modal: cursor, follow, and saved-text keys stay
               hidden behind the overlay and must not change state. */
            continue;
        }
        if (key == KEY_QUIT || (key == KEY_ESCAPE && group_count == 0)) {
            goto done;
        }
        if (group_count != 0) {
            if (key == KEY_ESCAPE) {
                group_count = 0;
                show_text = false;
            } else if (key == KEY_SPACE) {
                show_text = !show_text;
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
