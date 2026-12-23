#ifndef WIRETAP_PICKER_H
#define WIRETAP_PICKER_H

#include "interfaces.h"
#include "terminal.h"

const Interface *picker_choose(Terminal *terminal, const InterfaceList *list);
int picker_preview(void);
int picker_live(const char *selector, bool authorized);

#endif
