#include "help_text.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

static bool contains(const char *text, const char *needle)
{
    return strstr(text, needle) != NULL;
}

int main(void)
{
    /* Glossary covers the words a beginner meets first. */
    CHECK(help_glossary_count() >= 6);
    bool saw_ip = false, saw_port = false, saw_protocol = false;
    for (size_t i = 0; i < help_glossary_count(); ++i) {
        CHECK(help_glossary_term(i)[0] != '\0');
        CHECK(help_glossary_definition(i)[0] != '\0');
        saw_ip = saw_ip || strcmp(help_glossary_term(i), "IP address") == 0;
        saw_port = saw_port || strcmp(help_glossary_term(i), "port") == 0;
        saw_protocol = saw_protocol || strcmp(help_glossary_term(i), "protocol") == 0;
    }
    CHECK(saw_ip && saw_port && saw_protocol);
    CHECK(help_glossary_term(help_glossary_count())[0] == '\0');

    /* Every view key bar names Help and Quit or Cancel. */
    for (int view = HELP_VIEW_PICKER; view <= HELP_VIEW_BANDWIDTH; ++view) {
        const char *bar = help_key_bar((HelpView)view);
        CHECK(contains(bar, "? Help"));
        CHECK(contains(bar, "Q Quit") || contains(bar, "Q Cancel"));
    }
    CHECK(contains(help_key_bar(HELP_VIEW_LIVE), "/ Filter"));
    CHECK(contains(help_key_bar(HELP_VIEW_DETAIL), "select field"));
    /* Fitted bottom bar: full text wide, cut with dots narrow. */
    {
        char buffer[512];
        FILE *tmp = tmpfile();
        CHECK(tmp != NULL);
        help_key_bar_print(tmp, HELP_VIEW_LIVE, 120);
        help_key_bar_print(tmp, HELP_VIEW_LIVE, 38);
        help_key_bar_print(tmp, HELP_VIEW_DETAIL, 24);
        CHECK(fseek(tmp, 0, SEEK_SET) == 0);
        size_t got = fread(buffer, 1, sizeof buffer - 1, tmp);
        buffer[got] = '\0';
        fclose(tmp);
        CHECK(contains(buffer, "W Save"));
        CHECK(contains(buffer, "...\n"));
        size_t column = 0;
        int line = 0;
        for (size_t i = 0; buffer[i] != '\0'; ++i) {
            if (buffer[i] == '\n') { ++line; column = 0; }
            else { ++column; if (line == 1) CHECK(column <= 38); if (line == 2) CHECK(column <= 24); }
        }
        CHECK(line == 3);
    }
    /* Intro and permissions explain the no-admin saved-file path. */
    {
        char buffer[8192];
        FILE *tmp = tmpfile();
        CHECK(tmp != NULL);
        intro_print(tmp, 80);
        help_permissions_print(tmp, 80);
        help_print(tmp, 80);
        CHECK(fseek(tmp, 0, SEEK_SET) == 0);
        size_t got = fread(buffer, 1, sizeof buffer - 1, tmp);
        buffer[got] = '\0';
        fclose(tmp);
        CHECK(contains(buffer, "Welcome to Wiretap"));
        CHECK(contains(buffer, "no administrator access"));
        CHECK(contains(buffer, "never elevates itself"));
        CHECK(contains(buffer, "IP address:"));
        CHECK(contains(buffer, "Press ? in any view"));
        CHECK(contains(buffer, "other keys are paused"));
    }
    /* ASCII fallback and narrow-terminal fitting. */
    {
        char out[128];
        CHECK(help_ascii_fallback("a\xE2\x80\x94" "b\tc", out, sizeof out) == 5);
        CHECK(strcmp(out, "a?b c") == 0);
        CHECK(help_ascii_fallback("plain", out, sizeof out) == 5);
        CHECK(strcmp(out, "plain") == 0);
        CHECK(help_fit_line("Up/Down select packet", out, sizeof out, 10) == 10);
        CHECK(strcmp(out, "Up/Down...") == 0);
        CHECK(help_fit_line("short", out, sizeof out, 38) == 5);
        CHECK(strcmp(out, "short") == 0);
        /* Help at 38 columns: no line overflows the small terminal. */
        char buffer[8192];
        FILE *tmp = tmpfile();
        CHECK(tmp != NULL);
        help_print(tmp, 38);
        intro_print(tmp, 42);
        CHECK(fseek(tmp, 0, SEEK_SET) == 0);
        size_t got = fread(buffer, 1, sizeof buffer - 1, tmp);
        buffer[got] = '\0';
        fclose(tmp);
        size_t column = 0;
        for (size_t i = 0; buffer[i] != '\0'; ++i) {
            if (buffer[i] == '\n') {
                column = 0;
            } else {
                ++column;
                CHECK(column <= 42);
            }
        }
    }
    return 0;
}
