#ifndef WIRETAP_HELP_TEXT_H
#define WIRETAP_HELP_TEXT_H

#include <stddef.h>
#include <stdio.h>

/* Plain-English help, intro, and key-bar text shared by every view.
   All text is plain ASCII so it renders the same in Windows Terminal,
   a Linux terminal, and a redirected log file. Nothing here reads or
   writes any file: the intro is shown only when asked for. */

size_t help_glossary_count(void);
const char *help_glossary_term(size_t index);
const char *help_glossary_definition(size_t index);

#endif
