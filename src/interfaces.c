#include "interfaces.h"

#include <string.h>

#if defined(__linux__)
#include <net/if.h>

const char *interfaces_read(InterfaceList *list)
{
    struct if_nameindex *entries = if_nameindex();
    if (entries == NULL) {
        return "Could not list network interfaces.";
    }
    for (const struct if_nameindex *entry = entries; entry->if_index != 0; ++entry) {
        if (list->count == INTERFACE_LIMIT) {
            list->truncated = true;
            break;
        }
        if (entry->if_name != NULL && strlen(entry->if_name) < INTERFACE_TEXT) {
            Interface *row = &list->entries[list->count++];
            (void)strcpy(row->selector, entry->if_name);
            (void)strcpy(row->name, entry->if_name);
            row->kind = "Network adapter";
            row->capturable = true;
        }
    }
    if_freenameindex(entries);
    return NULL;
}
#elif !defined(_WIN32)
const char *interfaces_read(InterfaceList *list)
{
    (void)list;
    return "Interface listing is available on Linux and Windows only.";
}
#else
const char *interfaces_read(InterfaceList *list)
{
    (void)list;
    return "Interface listing is not yet available on this Windows build.";
}
#endif

/* Device labels are system input: don't allow them to send terminal controls. */
static void label_print(FILE *out, const char *label)
{
    for (; *label != '\0'; ++label) {
        unsigned char byte = (unsigned char)*label;
        (void)fputc(byte >= 32u && byte <= 126u ? byte : '?', out);
    }
}

void interfaces_print(FILE *out, const InterfaceList *list)
{
    fputs("A network interface is how this computer sends or receives network traffic.\n", out);
    if (list->count == 0) {
        fputs("No network interfaces found. Try an offline capture file instead.\n", out);
    }
    for (size_t index = 0; index < list->count; ++index) {
        const Interface *row = &list->entries[index];
        fprintf(out, "%zu. %s (", index + 1, row->kind);
        label_print(out, row->name);
        if (strcmp(row->selector, row->name) != 0 && row->selector[0] != '\0') {
            fputs("; ", out);
            label_print(out, row->selector);
        }
        fputs(row->capturable ? ")\n" : ") [not available for capture]\n", out);
    }
    if (list->truncated) {
        fputs("Additional interfaces are not shown.\n", out);
    }
}
