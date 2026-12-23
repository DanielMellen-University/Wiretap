#include "picker.h"
#include "live.h"
#include "view.h"

#include <inttypes.h>

const Interface *picker_choose(Terminal *terminal, const InterfaceList *list)
{
    size_t selected = interfaces_next(list, list->count, false);

    interfaces_print(stdout, list);
    if (selected == list->count) {
        puts("No selectable interface. Try --view-recorded with a PCAP file.");
        return NULL;
    }
    puts("Use the up/down arrows and Enter to select, or Q to cancel. Selecting does not start capture.");
    for (;;) {
        TerminalKey key;
        fputs("> ", stdout);
        interface_print(stdout, &list->entries[selected], selected + 1);
        fputc('\n', stdout);
        if (fflush(stdout) != 0) {
            return NULL;
        }
        do {
            key = terminal_poll(terminal, 100);
        } while (key != KEY_UP && key != KEY_DOWN && key != KEY_ENTER && key != KEY_QUIT);
        if (key == KEY_QUIT) {
            return NULL;
        }
        if (key == KEY_ENTER) {
            return &list->entries[selected];
        }
        selected = interfaces_next(list, selected, key == KEY_UP);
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
    ViewStream view;
} ActiveView;

static bool live_key_input(void *context)
{
    ActiveView *active = context;
    return view_stream_key(&active->view, terminal_poll(active->terminal, 0));
}

static void live_print_row(void *context, uint64_t millis, const Packet *packet,
                           uint32_t captured, uint32_t original)
{
    ActiveView *active = context;
    view_stream_row(&active->view, millis, packet, captured, original);
}

static int run_live(Terminal *terminal, const InterfaceList *list, const Interface *selection)
{
    ActiveView active = {terminal, {stdout, 0, 0, false, false, true}};
    const LiveHooks hooks = {&active, live_key_input, live_print_row};
    const char *error;
    fputs("Local view: ", stdout);
    interface_print(stdout, selection, (size_t)(selection - list->entries) + 1);
    puts("\nSpace pauses the view; Q stops. Up to 3 seconds or 128 reads. Metadata only.");
    view_heading(stdout);
    if (fflush(stdout) != 0) {
        return 1;
    }
    /* No frame list: live view does not retain a copy of either rows or packets. */
    error = live_platform_capture_to(selection->selector, NULL, &hooks);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    printf("Capture ended. Rows shown: %" PRIu64 ".", active.view.shown);
    if (active.view.hidden != 0) {
        printf(" Skipped while paused: %" PRIu64 ".", active.view.hidden);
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
         "Packet addresses will be shown in this terminal, not saved.");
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
