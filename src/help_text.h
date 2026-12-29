#ifndef WIRETAP_HELP_TEXT_H
#define WIRETAP_HELP_TEXT_H

#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>

/* Plain-English help, intro, and key-bar text shared by every view.
   All text is plain ASCII so it renders the same in Windows Terminal,
   a Linux terminal, and a redirected log file. Nothing here reads or
   writes any file: the intro is shown only when asked for. */

size_t help_glossary_count(void);
const char *help_glossary_term(size_t index);
const char *help_glossary_definition(size_t index);

typedef enum {
    HELP_VIEW_PICKER,
    HELP_VIEW_LIVE,
    HELP_VIEW_CONVERSATION,
    HELP_VIEW_CONVERSATION_GROUP,
    HELP_VIEW_DETAIL,
    HELP_VIEW_BANDWIDTH
} HelpView;

/* One consistent key bar per view, shown at the bottom of the screen
   so the keys that work there are always visible. */
const char *help_key_bar(HelpView view);

/* Print the view key bar as one line fitted to width columns (0 means
   no limit), for the bottom of the screen in every view. */
void help_key_bar_print(FILE *out, HelpView view, unsigned width);

/* Copy text keeping only printable ASCII. UTF-8 sequences and control
   bytes become a single '?', tabs become spaces, so help stays legible
   where Unicode is unavailable. Returns the length written. */
size_t help_ascii_fallback(const char *input, char *output, size_t capacity);

/* Fit one line into a narrow terminal: copy at most width columns,
   ending with "..." when text was cut. Width 0 means no limit. */
size_t help_fit_line(const char *input, char *output, size_t capacity,
                     unsigned width);

/* The ? help screen: every view and key in plain English, then the
   glossary. Width is the terminal width in columns, 0 for 80. */
void help_print(FILE *out, unsigned width);

/* First-run guide shown only on explicit request (--intro). Wiretap
   keeps no first-run marker and writes nothing to your home folder. */
void intro_print(FILE *out, unsigned width);

/* Why saved files need no admin rights and live capture might. */
void help_permissions_print(FILE *out, unsigned width);

#endif
