#ifndef A7R_LIFECYCLE_INGRESS_H
#define A7R_LIFECYCLE_INGRESS_H
#include "../lifecycle/owner.h"
#define LW_READY 0x80000000u
struct lw_control {
 uint32_t mailbox,error,prepared,prepare_claim,init_tid,main_tid,exit_tid;
 struct lo_control owner;
};
/* Lock-free early lifecycle mailbox prior to worker handoff seal.
 * Early INACT during cold battery-pull boot is retained without ACK until
 * all registered module slots have been adopted and proven quiescent. */
LO_EXPORT int lw_event(struct lw_control*,uint32_t event,uint32_t caller_tid);
LO_EXPORT int lw_prepare(struct lw_control*,const struct lo_config*);
LO_EXPORT int lw_tick(struct lw_control*,uint32_t now);
#endif
