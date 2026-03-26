#include "signature_engine.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define MAX_RULES 256
#define MAX_CONTENT 256

typedef struct {
    char content[MAX_CONTENT];
} Rule;

static Rule rules[MAX_RULES];
static int rule_count = 0;
static time_t last_mtime = 0;
static const char *rules_path = "/data/rules.ids";

static void str_to_lower(const char *src, char *dst, size_t n) {
    size_t i;
    for (i = 0; i + 1 < n && src[i] != '\0'; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

static void load_rules(void) {
    FILE *f = fopen(rules_path, "r");
    char line[1024];

    rule_count = 0;
    if (!f) {
        return;
    }

    while (fgets(line, sizeof(line), f) != NULL) {
        char *p = strstr(line, "content:\"");
        if (!p) {
            continue;
        }
        p += 9;
        char *end = strchr(p, '"');
        if (!end) {
            continue;
        }

        size_t len = (size_t)(end - p);
        if (len == 0 || len >= MAX_CONTENT) {
            continue;
        }
        if (rule_count >= MAX_RULES) {
            break;
        }

        strncpy(rules[rule_count].content, p, len);
        rules[rule_count].content[len] = '\0';
        rule_count++;
    }

    fclose(f);
}

static void reload_if_needed(void) {
    struct stat st;
    if (stat(rules_path, &st) != 0) {
        return;
    }
    if (last_mtime == 0 || st.st_mtime != last_mtime) {
        last_mtime = st.st_mtime;
        load_rules();
    }
}

int match_signature(const char *payload) {
    int i;
    char payload_l[4096];

    if (!payload) {
        return 0;
    }

    reload_if_needed();
    str_to_lower(payload, payload_l, sizeof(payload_l));

    for (i = 0; i < rule_count; i++) {
        char rule_l[MAX_CONTENT];
        str_to_lower(rules[i].content, rule_l, sizeof(rule_l));
        if (strstr(payload_l, rule_l) != NULL) {
            return 1;
        }
    }

    return 0;
}
