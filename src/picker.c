#include "picker.h"
#include "live.h"
#include "view.h"
#include "filter_edit.h"
#include "live_rows.h"
#include "bandwidth_scope.h"
#include "bandwidth_view.h"
#include "pcap_session.h"
#include "help_text.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

const Interface *picker_choose(Terminal *terminal, const InterfaceList *list)
{
    size_t selected = interfaces_next(list, list->count, false);

    interfaces_print(stdout, list);
    if (selected == list->count) {
        puts("No selectable interface. Try --view-recorded with a PCAP file.");
        return NULL;
    }
    puts("Selecting does not start capture.");
    {
        bool help_visible = false;
        for (;;) {
            TerminalKey key;
            if (!help_visible) {
                fputs("> ", stdout);
                interface_print(stdout, &list->entries[selected], selected + 1);
                fputc('\n', stdout);
            }
            help_key_bar_print(stdout, HELP_VIEW_PICKER, terminal_columns());
            if (fflush(stdout) != 0) {
                return NULL;
            }
            do {
                key = terminal_poll(terminal, 100);
            } while (key != KEY_UP && key != KEY_DOWN && key != KEY_ENTER &&
                     key != KEY_QUIT && key != KEY_HELP && key != KEY_ESCAPE);
            if (key == KEY_HELP) {
                help_visible = !help_visible;
                if (help_visible) {
                    help_print(stdout, terminal_columns());
                }
                continue;
            }
            if (key == KEY_ESCAPE && help_visible) {
                help_visible = false;
                continue;
            }
            if (help_visible && key != KEY_QUIT) {
                /* Help is modal: selection keys stay hidden. */
                continue;
            }
            if (key == KEY_ESCAPE) {
                continue;
            }
            if (key == KEY_QUIT) {
                return NULL;
            }
            if (key == KEY_ENTER) {
                return &list->entries[selected];
            }
            selected = interfaces_next(list, selected, key == KEY_UP);
        }
    }
}

int picker_preview(void)
{
    InterfaceList list = {0};
    Terminal terminal = {0};
    const char *error;
    const Interface *selection;
    if (!terminal_start(&terminal)) {
        fputs("Wiretap: the arrow-key picker needs an interactive terminal. Use --list-interfaces for a text list.\n",
              stderr);
        return 2;
    }
    error = interfaces_read(&list);
    if (error != NULL) {
        terminal_stop(&terminal);
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    selection = picker_choose(&terminal, &list);
    terminal_stop(&terminal);
    if (selection != NULL) {
        fputs("Selected ", stdout);
        interface_print(stdout, selection, (size_t)(selection - list.entries) + 1);
        fputs(". No capture started.\n", stdout);
    }
    return 0;
}


typedef struct {
    Terminal *terminal;
    const InterfaceList *interfaces;
    const Interface *selection;
    FilterEditor editor;
    LiveRows rows;
    Bandwidth bandwidth;
    bool bandwidth_available;
    bool bandwidth_visible;
    BandwidthOrder bandwidth_order;
    uint64_t last_draw;
    uint64_t observed;
    uint64_t paused_count;
    bool paused;
    bool stopped;
    bool dirty;
    bool reviewing;
    PcapSession session;
    bool save_requested;
    bool help_visible;
} ActiveView;

static bool live_draw(ActiveView *active)
{
    unsigned height;
    unsigned width;
    size_t matched;
    if (!terminal_screen_clear(active->terminal)) {
        active->stopped = true;
        return false;
    }
    terminal_screen_size(&height, &width);
    fputs("Local view: ", stdout);
    interface_print(stdout, active->selection,
                    (size_t)(active->selection - active->interfaces->entries) + 1);
    {
        char bar[160];
        help_fit_line(help_key_bar(HELP_VIEW_LIVE), bar, sizeof bar, width);
        printf("\n%s\n", bar);
    }
    if (active->help_visible) {
        help_print(stdout, width);
        active->last_draw = terminal_now_ms();
        active->dirty = false;
        if (fflush(stdout) != 0) {
            active->stopped = true;
        }
        return !active->stopped;
    }
    if (active->save_requested) {
        puts("Save requested: you will be asked for a .pcap file name when the view closes.");
    }
    if (active->reviewing) {
        puts("Capture stopped. Review recent headers for up to 15 seconds.");
    } else {
        puts(active->paused ? "Paused: new packets are not kept." : "Live: up to 3 seconds or 128 reads, headers only.");
    }
    if (active->bandwidth_visible) {
        if (active->bandwidth_available) {
            size_t budget = height > 11u ? (height - 11u) / (width >= 96u ? 2u : 3u) : 1u;
            printf("Bandwidth totals | %zu eligible of %zu kept headers | IP addresses only.\n",
                   active->bandwidth.eligible, active->bandwidth.observed);
            puts("Includes kept packets regardless of the row filter; total bytes, not a rate.");
            bandwidth_render(stdout, &active->bandwidth, active->bandwidth_order,
                             budget != 0 ? budget : 1u, NULL);
        } else {
            puts("Bandwidth unavailable: selected local address scope or memory unavailable.");
        }
    } else {
        filter_edit_print(stdout, &active->editor);
        view_heading(stdout);
        matched = live_rows_render(stdout, &active->rows, &active->editor.active,
                                   live_rows_view_limit(height, width));
        if (matched == 0 && active->rows.count != 0) {
            puts("No recent packets match the active filter.");
        }
        printf("Matched %zu of %zu recent rows.\n", matched, active->rows.count);
    }
    active->last_draw = terminal_now_ms();
    active->dirty = false;
    if (fflush(stdout) != 0) {
        active->stopped = true;
    }
    return !active->stopped;
}

static bool live_input(ActiveView *active, unsigned timeout)
{
    TerminalKey key = terminal_poll(active->terminal, timeout);
    bool changed;
    if (key == KEY_QUIT || ferror(stdout)) {
        active->stopped = true;
        return false;
    }
    changed = false;
    if (active->help_visible && key != KEY_HELP && key != KEY_ESCAPE) {
        /* Help is modal: save, bandwidth, sort, filter, and pause keys
           stay hidden behind the overlay and must not change state.
           Q already returned above, so quit still works. */
        return true;
    }
    if (key == KEY_HELP && !active->editor.open) {
        active->help_visible = !active->help_visible;
        changed = true;
    } else if (key == KEY_ESCAPE && active->help_visible) {
        active->help_visible = false;
        changed = true;
    } else if (key == KEY_BANDWIDTH || (key == KEY_ESCAPE && active->bandwidth_visible)) {
        active->bandwidth_visible = !active->bandwidth_visible;
        changed = true;
    } else if (key == KEY_SORT_ORDER && active->bandwidth_visible) {
        active->bandwidth_order = active->bandwidth_order == BANDWIDTH_BYTES ? BANDWIDTH_PACKETS : BANDWIDTH_BYTES;
        changed = true;
    } else if (key == KEY_SAVE && !active->editor.open) {
        active->save_requested = true;
        changed = true;
    } else {
        if (key == KEY_FILTER && active->bandwidth_visible) {
            active->bandwidth_visible = false;
            changed = true;
        }
        if (filter_edit_key(&active->editor, key, active->terminal->keys.character)) {
            changed = true;
        }
        active->terminal->keys.editing = active->editor.open;
    }
    if (key == KEY_SPACE && !active->reviewing) {
        active->paused = !active->paused;
        changed = true;
    }
    if (changed || (active->dirty && terminal_now_ms() - active->last_draw >= 50u)) {
        return live_draw(active);
    }
    return true;
}

static bool live_key_input(void *context)
{
    return live_input(context, 0);
}

static void live_print_row(void *context, uint64_t millis, const Packet *packet,
                           uint32_t captured, uint32_t original)
{
    ActiveView *active = context;
    if (active->stopped) {
        return;
    }
    ++active->observed;
    if (active->paused) {
        ++active->paused_count;
    } else {
        live_rows_push(&active->rows, packet, millis, captured, original);
        if (active->bandwidth_available) {
            (void)bandwidth_observe(&active->bandwidth, packet, original);
        }
        active->dirty = true;
        if (terminal_now_ms() - active->last_draw >= 50u) {
            (void)live_draw(active);
        }
    }
}

static void live_keep_frame(void *context, const uint8_t *bytes, uint32_t captured,
                            uint32_t original, uint32_t linktype)
{
    ActiveView *active = context;
    if (!active->paused) {
        session_add_now(&active->session, bytes, captured, original, linktype);
    }
}

/* Runs after the screen is restored, so the path can be typed normally. */
static void offer_session_save(Terminal *terminal, ActiveView *active)
{
    char line[1024];
    size_t length;
    const char *error;

    if (!active->save_requested) {
        return;
    }
    terminal_stop(terminal);
    printf("Save %zu captured packets to a .pcap file. Enter a new file name, or leave blank to skip.\n",
           active->session.count);
    if (fflush(stdout) != 0 || fgets(line, sizeof line, stdin) == NULL) {
        puts("Session not saved.");
        return;
    }
    length = strlen(line);
    while (length != 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
        line[--length] = '\0';
    }
    if (length == 0) {
        puts("Session not saved.");
        return;
    }
    error = session_save(&active->session, line);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return;
    }
    printf("Saved %zu packets to %s.\n", active->session.count, line);
    if (active->session.dropped != 0) {
        printf("Packets not kept for saving: %zu\n", active->session.dropped);
    }
}

static int run_live(Terminal *terminal, const InterfaceList *list, const Interface *selection)
{
    ActiveView active = {0};
    const LiveHooks hooks = {&active, live_key_input, live_print_row, live_keep_frame};
    BandwidthLocals locals;
    const char *error;
    active.terminal = terminal;
    active.interfaces = list;
    active.selection = selection;
    #if defined(_WIN32)
    session_init(&active.session, 228);
#else
    session_init(&active.session, 1);
#endif
    if (!terminal_screen_start(terminal)) {
        session_free(&active.session);
        fputs("Wiretap: the live filter needs a terminal that supports screen updates. "
              "Try a regular terminal window or --view-recorded for a saved capture.\n", stderr);
        return 1;
    }
    active.bandwidth_available = bandwidth_interface_locals(&locals, selection->selector) &&
        bandwidth_open(&active.bandwidth, LIVE_READ_LIMIT, &locals);
    if (!live_draw(&active)) {
        bandwidth_close(&active.bandwidth);
        terminal_screen_stop(terminal);
        session_free(&active.session);
        return 1;
    }
    error = live_platform_capture_to(selection->selector, NULL, &hooks);
    if (error == NULL && !active.stopped && active.rows.count != 0) {
        uint64_t started = terminal_now_ms();
        active.reviewing = true;
        if (live_draw(&active)) {
            /* The socket is closed. This only polls keyboard and renders the
             * existing bounded header history, then discards it on exit. */
            for (unsigned polls = 0; ; ++polls) {
                uint64_t now = terminal_now_ms();
                bool clock_ok = started != 0 && now >= started;
                if ((clock_ok ? now - started >= 15000u : polls >= 150u) ||
                    !live_input(&active, 100)) {
                    break;
                }
            }
        }
    }
    bandwidth_close(&active.bandwidth);
    terminal_screen_stop(terminal);
    offer_session_save(terminal, &active);
    session_free(&active.session);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    printf("Capture ended. Observed %" PRIu64 " packet headers.", active.observed);
    if (active.paused_count != 0) {
        printf(" Skipped while paused: %" PRIu64 ".", active.paused_count);
    }
    putchar('\n');
    return 0;
}

static bool confirm_capture(Terminal *terminal, const InterfaceList *list,
                            const Interface *selection)
{
    TerminalKey key;
    if (!terminal_flush(terminal)) {
        fputs("Wiretap: could not confirm a fresh keypress. No capture started.\n", stderr);
        return false;
    }
    fputs("Selected ", stdout);
    interface_print(stdout, selection, (size_t)(selection - list->entries) + 1);
    puts(".\nOnly observe this local interface if you own it or have permission. "
         "Packet addresses will be shown in this terminal. Nothing is written to disk unless you press W and choose a file.");
    puts("Press Y to confirm permission and start, or Q to cancel.");
    if (fflush(stdout) != 0) {
        return false;
    }
    do {
        key = terminal_poll(terminal, 100);
    } while (key != KEY_YES && key != KEY_QUIT);
    return key == KEY_YES;
}

int picker_live(const char *selector, bool authorized)
{
    InterfaceList list = {0};
    Terminal terminal = {0};
    const Interface *selection = NULL;
    const char *error;
    int status = 0;
    if (!terminal_start(&terminal)) {
        fputs("Wiretap: live packet rows require an interactive terminal; redirected capture is disabled.\n",
              stderr);
        return 2;
    }
    error = interfaces_read(&list);
    if (error == NULL && selector != NULL) {
        error = interfaces_select(&list, selector, &selection);
    }
    if (error != NULL) {
        terminal_stop(&terminal);
        fprintf(stderr, "Wiretap: %s Use --list-interfaces to see available choices.\n", error);
        return 2;
    }
    if (selector == NULL) {
        selection = picker_choose(&terminal, &list);
    }
    if (selection != NULL) {
        if (authorized || confirm_capture(&terminal, &list, selection)) {
            status = run_live(&terminal, &list, selection);
        } else {
            puts("Cancelled. No capture started.");
        }
    }
    terminal_stop(&terminal);
    return status;
}
