#ifndef A7R_OWNER_REPORT_CACHE_H
#define A7R_OWNER_REPORT_CACHE_H
#include <stdint.h>

#define OWNER_REPORT_WORDS 2048u
#define OWNER_REPORT_BYTES 8192u
#define OWNER_REPORT_ATTEMPTS 4u

struct owner_report_cache {
    uint32_t generation;
    uint32_t words[2][OWNER_REPORT_WORDS];
};

int owner_report_cache_publish(struct owner_report_cache *,
                               const uint32_t *frame, unsigned bytes);
int owner_report_cache_report(const struct owner_report_cache *,
                              uint32_t *out, unsigned bytes);
#endif
