#ifndef A7R_BARRIER_ADAPTER_H
#define A7R_BARRIER_ADAPTER_H
#include "ports.h"
struct rb_barrier_status {uint32_t initialized,warmup_attempted,warmup_result,runs;struct bp_report warmup;};
int rb_barrier_init(struct np_context*);
int rb_barrier_run(void*,struct bp_report*);
const struct rb_barrier_status*rb_barrier_status(void);
#endif
