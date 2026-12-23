#include "filter_edit.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

static void type(FilterEditor *edit, const char *value)
{
    while (*value != '\0') {
        (void)filter_edit_key(edit, KEY_TEXT, (unsigned char)*value++);
    }
}

int main(void)
{
    FilterEditor edit = {0};
    Packet packet = {0};
    CHECK(!filter_edit_key(&edit, KEY_TEXT, 'x'));
    CHECK(filter_edit_key(&edit, KEY_FILTER, 0));
    type(&edit, "tcp port 44x");
    CHECK(filter_edit_key(&edit, KEY_BACKSPACE, 0));
    type(&edit, "3");
    CHECK(edit.open && edit.active.count == 0);
    CHECK(filter_edit_key(&edit, KEY_ENTER, 0));
    CHECK(!edit.open && edit.active.count == 2 && strcmp(edit.applied, "tcp port 443") == 0);
    packet.family = 4;
    packet.ip_protocol = 6;
    packet.has_ports = true;
    packet.destination_port = 443;
    CHECK(filter_matches(&edit.active, &packet));
    CHECK(filter_edit_key(&edit, KEY_FILTER, 0));
    CHECK(strcmp(edit.draft, "tcp port 443") == 0);
    type(&edit, " unrecognized");
    CHECK(filter_edit_key(&edit, KEY_ENTER, 0));
    CHECK(edit.open && edit.error != NULL && filter_matches(&edit.active, &packet));
    {
        FILE *out = tmpfile();
        char shown[512] = {0};
        CHECK(out != NULL);
        filter_edit_print(out, &edit);
        rewind(out);
        CHECK(fread(shown, 1, sizeof shown - 1, out) > 0);
        CHECK(fclose(out) == 0);
        CHECK(strstr(shown, "Filter: tcp port 443") != NULL);
        CHECK(strstr(shown, "Try: dns, 192.168.1.5, or tcp port 443.") != NULL);
    }
    CHECK(filter_edit_key(&edit, KEY_ESCAPE, 0));
    CHECK(!edit.open && edit.active.count == 0 && edit.draft[0] == '\0');
    CHECK(!filter_edit_key(&edit, KEY_ESCAPE, 0));
    CHECK(filter_edit_key(&edit, KEY_FILTER, 0));
    for (size_t i = 0; i <= FILTER_TEXT_LIMIT; ++i) {
        CHECK(filter_edit_key(&edit, KEY_TEXT, 'x'));
    }
    CHECK(edit.length == FILTER_TEXT_LIMIT && edit.overflow);
    CHECK(!filter_edit_key(&edit, KEY_ENTER, 0) && edit.open && edit.active.count == 0);
    CHECK(filter_edit_key(&edit, KEY_BACKSPACE, 0) && !edit.overflow);
    return 0;
}
