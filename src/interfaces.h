#ifndef WIRETAP_INTERFACES_H
#define WIRETAP_INTERFACES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#define INTERFACE_LIMIT 64u
#define INTERFACE_TEXT 96u

typedef struct {
    char selector[INTERFACE_TEXT];
    char name[INTERFACE_TEXT];
    const char *kind;
    bool capturable;
} Interface;

typedef struct {
    Interface entries[INTERFACE_LIMIT];
    size_t count;
    bool truncated;
} InterfaceList;

const char *interfaces_read(InterfaceList *list);
const char *interfaces_select(const InterfaceList *list, const char *input,
                              const Interface **selected);
bool interfaces_parse_linux(InterfaceList *list, FILE *input);
size_t interfaces_next(const InterfaceList *list, size_t current, bool backward);
void interface_print(FILE *out, const Interface *row, size_t number);
void interfaces_sort(InterfaceList *list);
void interfaces_print(FILE *out, const InterfaceList *list);

#endif
