#include "interfaces.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    InterfaceList list = {{
        {"wireless0", "Office Wi-Fi", "Wi-Fi", true},
        {"10.0.0.2", "Ethernet", "Ethernet", true},
        {"lo", "lo", "Loopback", true},
        {"10.0.0.1", "Ethernet", "Ethernet", true},
    }, 4, false};
    interfaces_sort(&list);
    CHECK(strcmp(list.entries[0].selector, "10.0.0.1") == 0);
    CHECK(strcmp(list.entries[1].selector, "10.0.0.2") == 0);
    CHECK(strcmp(list.entries[2].selector, "lo") == 0);
    CHECK(strcmp(list.entries[3].selector, "wireless0") == 0);
    return 0;
}
