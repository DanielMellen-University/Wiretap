#include "picker.h"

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
        (void)fflush(stdout);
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
