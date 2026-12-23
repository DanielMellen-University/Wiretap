#include "view.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    Packet packet = {0};
    char output[512] = {0};
    FILE *fixture = tmpfile();
    ViewStream view = {fixture, 0, 0, false, false, true};
    CHECK(fixture != NULL);
    view_stream_row(&view, 100, &packet, 12, 12);
    CHECK(view_stream_key(&view, KEY_SPACE));
    view_stream_row(&view, 200, &packet, 13, 13);
    CHECK(view_stream_key(&view, KEY_SPACE));
    view_stream_row(&view, 300, &packet, 14, 14);
    CHECK(!view_stream_key(&view, KEY_QUIT));
    view_stream_row(&view, 400, &packet, 15, 15);
    CHECK(view.shown == 2 && view.hidden == 1);
    CHECK(!view_stream_key(&view, KEY_SPACE));
    rewind(fixture);
    CHECK(fread(output, 1, sizeof output - 1, fixture) > 0);
    CHECK(fclose(fixture) == 0);
    CHECK(strstr(output, "0.100") != NULL && strstr(output, "0.300") != NULL);
    CHECK(strstr(output, "0.200") == NULL && strstr(output, "0.400") == NULL);
    CHECK(strstr(output, "[Paused]") != NULL && strstr(output, "[Resumed]") != NULL);
    return 0;
}
