#include "interfaces.h"

#include <string.h>

#if defined(__linux__)
#include <dirent.h>
#include <errno.h>
#include <net/if.h>

static const char *linux_kind(const char *name)
{
    if (strcmp(name, "lo") == 0) {
        return "Loopback";
    }
    if (strncmp(name, "wl", 2) == 0) {
        return "Wi-Fi";
    }
    if (strncmp(name, "en", 2) == 0 || strncmp(name, "eth", 3) == 0) {
        return "Ethernet";
    }
    return "Network adapter";
}

static void linux_add(InterfaceList *list, const char *name)
{
    if (name == NULL || name[0] == '.' || strlen(name) >= INTERFACE_TEXT) {
        return;
    }
    if (list->count == INTERFACE_LIMIT) {
        list->truncated = true;
        return;
    }
    Interface *row = &list->entries[list->count++];
    (void)strcpy(row->selector, name);
    (void)strcpy(row->name, name);
    row->kind = linux_kind(name);
    row->capturable = true;
}

static const char *linux_read_sysfs(InterfaceList *list)
{
    DIR *directory = opendir("/sys/class/net");
    if (directory == NULL) {
        return "Could not list network interfaces.";
    }
    for (;;) {
        struct dirent *entry;
        errno = 0;
        entry = readdir(directory);
        if (entry == NULL) {
            const int error = errno;
            (void)closedir(directory);
            return error == 0 ? NULL : "Could not finish reading network interface names.";
        }
        linux_add(list, entry->d_name);
        if (list->truncated) {
            (void)closedir(directory);
            return NULL;
        }
    }
}

const char *interfaces_read(InterfaceList *list)
{
    struct if_nameindex *entries = if_nameindex();
    if (entries == NULL) {
        return linux_read_sysfs(list);
    }
    for (const struct if_nameindex *entry = entries; entry->if_index != 0; ++entry) {
        linux_add(list, entry->if_name);
        if (list->truncated) {
            break;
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
