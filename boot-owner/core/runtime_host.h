#ifndef A7R_RUNTIME_HOST_H
#define A7R_RUNTIME_HOST_H
#include "../bootstrap/bootstrap_gate.h"
#include "../../include/a7r_payload_abi.h"

/* Built-in business-agnostic resident lifecycle slot (Slot 0).
 * Allows liba7r_boot_owner.so to boot, reach READY/ACCEPTED, and traverse full
 * INACT/SUS/RES/ACT/EXIT power cycles standalone with zero external DSOs, while
 * optionally bridging synchronous pause/resume/exit hooks for a pinned payload.
 */
struct rh_status {
 uint32_t abi,bytes,stage,error,accepted,hooks_registered;
 uint32_t pause_callbacks,resume_callbacks,quiescent_polls,exit_polls;
 uint32_t last_resumed_epoch,payload_quiescent,payload_exited,finish_stage,finish_error;
};

struct rh_context {
 uint32_t pid,worker_tid;
 uint8_t instance_id[16];
 struct lp_control control;
 uint32_t hooks_claimed,hooks_ready;
 void *pinned_handle;
 struct a7r_payload_hooks hooks;
 struct rh_status s;
};

int rh_open(struct rh_context *h,uint32_t pid,uint32_t worker_tid,const uint8_t instance_id[16]);
const struct a7r_power_api *rh_power_api(void);
int rh_start(struct rh_context *h,struct bg_control *b);
/* 0 idle/ok, 1 transitional progress/pending, -1 fatal error */
int rh_tick(struct rh_context *h);
int rh_register_hooks(struct rh_context *h,void *pinned_handle,const struct a7r_payload_hooks *hooks);
/* 0 retired/complete, 1 retiring/pending, -1 fatal error */
int rh_finish(struct rh_context *h,const struct lo_status *proof);
void rh_snapshot_status(const struct rh_context *h,struct rh_status *out);
#endif
