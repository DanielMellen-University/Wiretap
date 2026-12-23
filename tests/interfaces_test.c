#include "interfaces.h"
#include "linux_framing.h"

#if defined(__linux__)
#include <net/if_arp.h>
#endif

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
    InterfaceList parsed = {0};
    FILE *fixture = tmpfile();
    const Interface *selected;
    CHECK(fixture != NULL);
    CHECK(fputs("Inter-| Receive | Transmit\n"
                " face |bytes packets| bytes packets\n"
                "  lo: 25 1 0 0\n"
                "  wlan0: 400 2 0 0\n"
                "not an adapter: 40 2\n"
                "invalid: counters did not start\n"
                "      eth1 : 501 5\n", fixture) >= 0);
    rewind(fixture);
    CHECK(interfaces_parse_linux(&parsed, fixture));
    CHECK(fclose(fixture) == 0);
    CHECK(parsed.count == 3);
    CHECK(strcmp(parsed.entries[0].kind, "Loopback") == 0);
    CHECK(strcmp(parsed.entries[1].kind, "Wi-Fi") == 0);
    CHECK(strcmp(parsed.entries[2].kind, "Ethernet") == 0);
    CHECK(strcmp(parsed.entries[2].name, "eth1") == 0);
    CHECK(!parsed.entries[0].capturable && !parsed.entries[1].capturable &&
          !parsed.entries[2].capturable);
#if defined(__linux__)
    CHECK(linux_ethernet_framing(ARPHRD_ETHER));
    CHECK(linux_ethernet_framing(ARPHRD_LOOPBACK));
    CHECK(!linux_ethernet_framing(ARPHRD_NONE));
    CHECK(!linux_ethernet_framing(ARPHRD_TUNNEL));
    CHECK(linux_frame_matches(ARPHRD_ETHER, ARPHRD_ETHER));
    CHECK(linux_frame_matches(ARPHRD_LOOPBACK, ARPHRD_LOOPBACK));
    CHECK(!linux_frame_matches(ARPHRD_ETHER, ARPHRD_NONE));
    CHECK(!linux_frame_matches(ARPHRD_NONE, ARPHRD_NONE));
    CHECK(!linux_frame_matches(ARPHRD_LOOPBACK, ARPHRD_ETHER));
#endif
    interfaces_sort(&list);
    CHECK(strcmp(list.entries[0].selector, "10.0.0.1") == 0);
    CHECK(strcmp(list.entries[1].selector, "10.0.0.2") == 0);
    CHECK(strcmp(list.entries[2].selector, "lo") == 0);
    CHECK(strcmp(list.entries[3].selector, "wireless0") == 0);
    CHECK(interfaces_select(&list, "1", &selected) == NULL);
    CHECK(selected == &list.entries[0]);
    CHECK(interfaces_select(&list, "10.0.0.2", &selected) == NULL);
    CHECK(selected == &list.entries[1]);
    CHECK(interfaces_select(&list, "Office Wi-Fi", &selected) == NULL);
    CHECK(selected == &list.entries[3]);
    CHECK(interfaces_select(&list, "Ethernet", &selected) != NULL && selected == NULL);
    CHECK(interfaces_select(&list, "0", &selected) != NULL && selected == NULL);
    CHECK(interfaces_select(&list, "9999999999999999999", &selected) != NULL);
    CHECK(interfaces_select(&list, "1junk", &selected) != NULL);
    CHECK(interfaces_select(&list, "", &selected) != NULL);
    list.entries[0].capturable = false;
    CHECK(interfaces_select(&list, "1", &selected) != NULL && selected == NULL);
    list.entries[0] = list.entries[1];
    CHECK(interfaces_select(&list, "1", &selected) != NULL && selected == NULL);
    CHECK(interfaces_next(&list, list.count, false) == 2);
    CHECK(interfaces_next(&list, list.count, true) == 3);
    CHECK(interfaces_next(&list, 2, true) == 3);
    CHECK(interfaces_next(&list, 3, false) == 2);
    list.entries[2].capturable = false;
    list.entries[3].capturable = false;
    CHECK(interfaces_next(&list, 0, false) == list.count);
    Interface bad_label = {"wired", "unsafe\x1b[31m", "Ethernet", true};
    char printed[128] = {0};
    fixture = tmpfile();
    CHECK(fixture != NULL);
    interface_print(fixture, &bad_label, 1);
    rewind(fixture);
    CHECK(fread(printed, 1, sizeof printed - 1, fixture) > 0);
    CHECK(fclose(fixture) == 0);
    CHECK(strchr(printed, 27) == NULL);
    CHECK(strstr(printed, "Ethernet (unsafe?[31m; wired)") != NULL);

    InterfaceList empty = {0};
    CHECK(interfaces_next(&empty, 0, false) == 0);
    return 0;
}
