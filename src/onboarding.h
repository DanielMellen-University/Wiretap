#ifndef WIRETAP_ONBOARDING_H
#define WIRETAP_ONBOARDING_H

#include <stdio.h>

/* Plain output: useful before a terminal session or in redirected output. */
void onboarding_intro(FILE *out);

/* Render one ASCII footer row without touching the last terminal column. */
void onboarding_keys(FILE *out, unsigned columns, const char *wide, const char *compact);

#endif
