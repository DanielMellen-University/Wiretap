#include "interfaces.h"
#include "linux_framing.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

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
    /* The inventory has a name, not evidence that its framing is supported. */
    row->capturable = false;
}

/* Parse only the interface label of each /proc/net/dev record, never its counters. */
bool interfaces_parse_linux(InterfaceList *list, FILE *input)
{
    char line[512];
    while (fgets(line, (int)sizeof line, input) != NULL) {
        char *name = line;
        char *colon;
        char *end;
        char *number;
        if (strchr(line, '\n') == NULL && !feof(input)) {
            int byte;
            while ((byte = fgetc(input)) != EOF && byte != '\n') {}
            continue;
        }
        colon = strchr(line, ':');
        if (colon == NULL) {
            continue;
        }
        while (name < colon && isspace((unsigned char)*name)) {
            ++name;
        }
        number = colon + 1;
        while (isspace((unsigned char)*number)) {
            ++number;
        }
        if (*number < '0' || *number > '9') {
            continue;
        }
        end = colon;
        while (end > name && isspace((unsigned char)end[-1])) {
            --end;
        }
        *end = '\0';
        if (name == end || strpbrk(name, " /\t\r\n") != NULL) {
            continue;
        }
        linux_add(list, name);
        if (list->truncated) {
            break;
        }
    }
    return !ferror(input);
}

#if defined(WIRETAP_TEST_INTERFACE_INVENTORY)
static const char *platform_interfaces_read(InterfaceList *list)
{
    linux_add(list, "eth-test");
    linux_add(list, "lo");
    for (size_t i = 0; i < list->count; ++i) {
        list->entries[i].capturable = true;
    }
    return NULL;
}
#elif defined(__linux__)
#include <dirent.h>
#include <errno.h>
#include <net/if.h>

static const char *linux_read_proc(InterfaceList *list)
{
    FILE *input = fopen("/proc/net/dev", "r");
    bool read_ok;
    if (input == NULL) {
        return "Could not list network interfaces.";
    }
    read_ok = interfaces_parse_linux(list, input);
    (void)fclose(input);
    return read_ok ? NULL : "Could not finish reading network interface names.";
}

static const char *linux_read_sysfs(InterfaceList *list)
{
    DIR *directory = opendir("/sys/class/net");
    if (directory == NULL) {
        return linux_read_proc(list);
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

static const char *platform_interfaces_read(InterfaceList *list)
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
static const char *platform_interfaces_read(InterfaceList *list)
{
    (void)list;
    return "Interface listing is available on Linux and Windows only.";
}
#else
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ipifcons.h>

static const char *windows_kind(ULONG type)
{
    switch (type) {
    case IF_TYPE_SOFTWARE_LOOPBACK: return "Loopback";
    case IF_TYPE_IEEE80211: return "Wi-Fi";
    case IF_TYPE_ETHERNET_CSMACD: return "Ethernet";
    case IF_TYPE_TUNNEL: return "Tunnel";
    default: return "Network adapter";
    }
}

static const char *windows_discover(IP_ADAPTER_ADDRESSES **addresses)
{
    ULONG size = 16u * 1024u;
    for (unsigned attempt = 0; attempt < 3 && size <= 1024u * 1024u; ++attempt) {
        IP_ADAPTER_ADDRESSES *allocation = malloc(size);
        ULONG result;
        if (allocation == NULL) {
            return "Could not allocate the network interface list.";
        }
        result = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST |
            GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
            GAA_FLAG_INCLUDE_ALL_INTERFACES, NULL, allocation, &size);
        if (result == NO_ERROR) {
            *addresses = allocation;
            return NULL;
        }
        free(allocation);
        if (result == ERROR_NO_DATA) {
            return NULL;
        }
        if (result != ERROR_BUFFER_OVERFLOW) {
            break;
        }
    }
    return "Could not list network interfaces.";
}

static void windows_name(Interface *row, const WCHAR *label)
{
    if (label == NULL || WideCharToMultiByte(CP_UTF8, 0, label, -1, row->name,
            (int)sizeof row->name, NULL, NULL) == 0 || row->name[0] == '\0') {
        (void)snprintf(row->name, sizeof row->name, "%s", row->kind);
    }
}

static const struct sockaddr_in *windows_address(const IP_ADAPTER_UNICAST_ADDRESS *address)
{
    if (address->Address.lpSockaddr == NULL ||
        address->Address.iSockaddrLength < (int)sizeof(struct sockaddr_in) ||
        address->Address.lpSockaddr->sa_family != AF_INET) {
        return NULL;
    }
    return (const struct sockaddr_in *)address->Address.lpSockaddr;
}

static void windows_row(InterfaceList *list, const IP_ADAPTER_ADDRESSES *entry,
                        const struct sockaddr_in *address)
{
    Interface *row;
    if (list->count == INTERFACE_LIMIT) {
        list->truncated = true;
        return;
    }
    row = &list->entries[list->count++];
    row->kind = windows_kind(entry->IfType);
    windows_name(row, entry->FriendlyName);
    if (address != NULL) {
        const unsigned char *ip = (const unsigned char *)&address->sin_addr;
        (void)snprintf(row->selector, sizeof row->selector, "%u.%u.%u.%u",
            (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
        row->capturable = entry->OperStatus == IfOperStatusUp &&
            (ip[0] != 0 || ip[1] != 0 || ip[2] != 0 || ip[3] != 0) && ip[0] < 224;
    }
}

static const char *platform_interfaces_read(InterfaceList *list)
{
    IP_ADAPTER_ADDRESSES *entries = NULL;
    const char *error = windows_discover(&entries);
    if (error != NULL) {
        return error;
    }
    for (const IP_ADAPTER_ADDRESSES *entry = entries;
         entry != NULL && !list->truncated; entry = entry->Next) {
        bool found = false;
        for (const IP_ADAPTER_UNICAST_ADDRESS *unicast = entry->FirstUnicastAddress;
             unicast != NULL && !list->truncated; unicast = unicast->Next) {
            const struct sockaddr_in *address = windows_address(unicast);
            if (address != NULL) {
                windows_row(list, entry, address);
                found = true;
            }
        }
        if (!found) {
            windows_row(list, entry, NULL);
        }
    }
    free(entries);
    return NULL;
}
#endif

static int compare_rows(const void *left, const void *right)
{
    const Interface *a = left;
    const Interface *b = right;
    int order = strcmp(a->kind, b->kind);
    if (order == 0) {
        order = strcmp(a->name, b->name);
    }
    if (order == 0) {
        order = strcmp(a->selector, b->selector);
    }
    return order;
}

void interfaces_sort(InterfaceList *list)
{
    qsort(list->entries, list->count, sizeof list->entries[0], compare_rows);
}

const char *interfaces_read(InterfaceList *list)
{
    const char *error = platform_interfaces_read(list);
    if (error == NULL) {
#if defined(__linux__) && !defined(WIRETAP_TEST_INTERFACE_INVENTORY)
        for (size_t i = 0; i < list->count; ++i) {
            unsigned type;
            Interface *row = &list->entries[i];
            row->capturable = linux_read_hardware_type(row->selector, &type) &&
                              linux_ethernet_framing(type);
        }
#endif
        interfaces_sort(list);
    }
    return error;
}

static const char *safe_selection(const InterfaceList *list, const Interface *row,
                                  const Interface **selected)
{
    if (!row->capturable || row->selector[0] == '\0') {
        return "That interface is not available for capture.";
    }
    for (size_t i = 0; i < list->count; ++i) {
        if (&list->entries[i] != row && strcmp(list->entries[i].selector, row->selector) == 0) {
            return "That capture address belongs to more than one adapter. Choose another interface.";
        }
    }
    *selected = row;
    return NULL;
}

const char *interfaces_select(const InterfaceList *list, const char *input,
                              const Interface **selected)
{
    const char *cursor = input;
    const Interface *match = NULL;
    size_t number = 0;
    *selected = NULL;
    if (*input == '\0') {
        return "Enter an interface name or number from the list.";
    }
    while (*cursor >= '0' && *cursor <= '9') {
        if (number <= INTERFACE_LIMIT) {
            number = number * 10u + (size_t)(*cursor - '0');
        }
        ++cursor;
    }
    if (*cursor == '\0') {
        if (number == 0 || number > list->count) {
            return "Interface number is not on the list.";
        }
        return safe_selection(list, &list->entries[number - 1u], selected);
    }

    for (size_t i = 0; i < list->count; ++i) {
        const Interface *row = &list->entries[i];
        if (strcmp(row->selector, input) == 0) {
            return safe_selection(list, row, selected);
        }
    }
    for (size_t i = 0; i < list->count; ++i) {
        const Interface *row = &list->entries[i];
        if (strcmp(row->name, input) == 0) {
            if (match != NULL) {
                return "That name matches more than one interface. Choose a number from the list.";
            }
            match = row;
        }
    }
    return match == NULL ? "Interface name is not on the list." : safe_selection(list, match, selected);
}

size_t interfaces_next(const InterfaceList *list, size_t current, bool backward)
{
    if (list->count == 0) {
        return 0;
    }
    size_t index = current < list->count ? current : backward ? 0 : list->count - 1;
    for (size_t tried = 0; tried < list->count; ++tried) {
        const Interface *selected = NULL;
        if (backward) {
            index = index == 0 ? list->count - 1 : index - 1;
        } else {
            index = index + 1 == list->count ? 0 : index + 1;
        }
        if (safe_selection(list, &list->entries[index], &selected) == NULL) {
            return index;
        }
    }
    return list->count;
}

/* Device labels are system input: don't allow them to send terminal controls. */
static void label_print(FILE *out, const char *label)
{
    for (; *label != '\0'; ++label) {
        unsigned char byte = (unsigned char)*label;
        (void)fputc(byte >= 32u && byte <= 126u ? byte : '?', out);
    }
}

void interface_print(FILE *out, const Interface *row, size_t number)
{
    fprintf(out, "%zu. %s (", number, row->kind);
    label_print(out, row->name);
    if (strcmp(row->selector, row->name) != 0 && row->selector[0] != '\0') {
        fputs("; ", out);
        label_print(out, row->selector);
    }
    fputs(row->capturable ? ")" : ") [not available for capture]", out);
}

void interfaces_print(FILE *out, const InterfaceList *list)
{
    fputs("A network interface is how this computer sends or receives network traffic.\n", out);
    if (list->count == 0) {
        fputs("No network interfaces found. Try an offline capture file instead.\n", out);
    }
    for (size_t index = 0; index < list->count; ++index) {
        interface_print(out, &list->entries[index], index + 1);
        fputc('\n', out);
    }
    if (list->truncated) {
        fputs("Additional interfaces are not shown.\n", out);
    }
}
