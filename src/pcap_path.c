#include "pcap_path.h"

#include <string.h>

static bool separator(char c, bool windows)
{
    return c == '/' || (windows && c == '\\');
}

static char upper(char c)
{
    return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
}

static bool equal_upper(const char *text, const char *expected, size_t n)
{
    if (strlen(expected) != n) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (upper(text[i]) != expected[i]) {
            return false;
        }
    }
    return true;
}

static bool windows_component(const char *name, size_t n)
{
    static const char *const devices[] = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"};
    size_t base = 0;
    if (name[n - 1] == '.' || name[n - 1] == ' ') {
        return false;
    }
    while (base < n && name[base] != '.') {
        ++base;
    }
    while (base != 0 && name[base - 1] == ' ') {
        --base;
    }
    for (size_t i = 0; i < sizeof devices / sizeof devices[0]; ++i) {
        if (equal_upper(name, devices[i], base)) {
            return false;
        }
    }
    /* Non-ASCII is rejected in the scanner, including device-name superscripts. */
    return !(base == 4 && name[3] >= '0' && name[3] <= '9' &&
        (equal_upper(name, "COM", 3) || equal_upper(name, "LPT", 3)));
}

bool pcap_path_parse(PcapPath *path, const char *argument, bool windows)
{
    const char *p = argument;
    size_t used = 0;
    *path = (PcapPath){0};
    if (*p == '\0' || strlen(p) >= sizeof path->names ||
        (separator(p[0], windows) && separator(p[1], windows))) {
        return false;
    }
    if (windows && p[1] == ':') {
        char drive = upper(p[0]);
        if (drive < 'A' || drive > 'Z' || !separator(p[2], true)) {
            return false;
        }
        path->drive = drive;
        p += 2;
    } else if (windows && separator(*p, true)) {
        return false; /* No UNC, device namespace, or current-drive root shorthand. */
    }
    path->absolute = separator(*p, windows);
    if (path->absolute) {
        ++p;
    }
    while (*p != '\0') {
        const char *start = p;
        size_t n;
        while (*p != '\0' && !separator(*p, windows)) {
            unsigned char c = (unsigned char)*p;
            if (c < 32u || c == 127u || *p == ':' || *p == '\\' ||
                (windows && (c > 126u || strchr("<>\"|?*", *p) != NULL))) {
                return false;
            }
            ++p;
        }
        n = (size_t)(p - start);
        if (n == 0 || (n == 2 && start[0] == '.' && start[1] == '.')) {
            return false;
        }
        if (n != 1 || start[0] != '.') {
            if (path->count == PCAP_PATH_COMPONENTS || (windows && !windows_component(start, n))) {
                return false;
            }
            path->offsets[path->count++] = used;
            memcpy(path->names + used, start, n);
            used += n + 1;
        } else if (*p == '\0') {
            return false;
        }
        if (*p != '\0' && *++p == '\0') {
            return false;
        }
    }
    return path->count != 0;
}

bool pcap_path_export_name(const PcapPath *path)
{
    const char *leaf;
    size_t n;
    if (path->count == 0) {
        return false;
    }
    leaf = path->names + path->offsets[path->count - 1];
    n = strlen(leaf);
    return n > 5 && equal_upper(leaf + n - 5, ".PCAP", 5);
}
