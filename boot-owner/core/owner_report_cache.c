#include "owner_report_cache.h"

int owner_report_cache_publish(struct owner_report_cache *cache,
                               const uint32_t *frame, unsigned bytes) {
    if (!cache || !frame || bytes!=OWNER_REPORT_BYTES) return -1;
    uint32_t previous=__atomic_load_n(&cache->generation,__ATOMIC_RELAXED);
    uint32_t next=previous+1u;
    if (!next) next=2u;
    uint32_t *target=cache->words[next&1u];
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (unsigned i=0;i<OWNER_REPORT_WORDS;i++) {
        __atomic_store_n(target+i,frame[i],__ATOMIC_RELAXED);
    }
    __atomic_store_n(&cache->generation,next,__ATOMIC_RELEASE);
    return 0;
}

int owner_report_cache_report(const struct owner_report_cache *cache,
                              uint32_t *out, unsigned bytes) {
    if (!cache || !out || bytes!=OWNER_REPORT_BYTES) return -1;
    for (unsigned attempt=0;attempt<OWNER_REPORT_ATTEMPTS;attempt++) {
        uint32_t before=__atomic_load_n(&cache->generation,__ATOMIC_ACQUIRE);
        if (!before) continue;
        const uint32_t *source=cache->words[before&1u];
        for (unsigned i=0;i<OWNER_REPORT_WORDS;i++) {
            out[i]=__atomic_load_n(source+i,__ATOMIC_RELAXED);
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t after=__atomic_load_n(&cache->generation,__ATOMIC_ACQUIRE);
        if (before==after) return 0;
    }
    return 1;
}
