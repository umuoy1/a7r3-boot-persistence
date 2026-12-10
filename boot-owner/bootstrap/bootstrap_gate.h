#ifndef A7R_BOOTSTRAP_GATE_H
#define A7R_BOOTSTRAP_GATE_H
#include "ingress.h"
#define BG_SLOT(i) (1u<<(i))
enum {BG_OK,BG_PENDING,BG_REJECT,BG_FAILED};
struct bg_control {
 struct lw_control ingress;
 uint32_t target_mask,begun,accepted,inflight,error,ready;
};
/* Generic 1..LO_MAX_MODULES sequential adoption gate.
 * Native callbacks always enter bg_event, including during construction.
 * No lifecycle ACK is emitted before all configured slots are adopted. */
int bg_prepare(struct bg_control*,const struct lo_config*);
int bg_begin(struct bg_control*);
int bg_enter(struct bg_control*,uint32_t);
int bg_adopt(struct bg_control*,uint32_t);
int bg_event(struct bg_control*,uint32_t,uint32_t);
int bg_tick(struct bg_control*,uint32_t);
int bg_fail(struct bg_control*,uint32_t);
#endif
