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
    return 0;
}
