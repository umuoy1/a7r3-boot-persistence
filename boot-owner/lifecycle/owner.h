#ifndef A7R_LIFECYCLE_OWNER_H
#define A7R_LIFECYCLE_OWNER_H
#include "power_lifecycle.h"
#include "../barrier/probe.h"
#define LO_BUILD 0x3120b301u
#define LO_MODULE_BUILD 0x3120b302u
#define LO_MAX_MODULES 4u
/* Generic 1..LO_MAX_MODULES power-domain & lifecycle coordinator.
 * One serialized IM callback thread, one dedicated owner worker thread. */
enum {LO_INIT=1,LO_INACT,LO_SUS,LO_RES,LO_ACT,LO_EXIT};
enum {LO_OK,LO_PENDING,LO_ALREADY,LO_INVALID,LO_ERROR};
struct lo_im_state {uint32_t pid,descriptor,module_id,type,state,pending;};
struct lo_ports {
 void*context;uint32_t(*tid)(void*);
 int(*native_state)(void*,uint32_t,struct lo_im_state*);
 int(*completion)(void*,uint32_t,uint32_t);
 int(*barrier)(void*,struct bp_report*);
};
struct lo_module_config {
 const struct a7r_power_api*api;
 uint8_t id[16];
};
struct lo_config {
 struct lo_ports port;
 uint32_t pid,im_tid,worker_tid,descriptor,module_count;
 struct lo_module_config modules[LO_MAX_MODULES];
};
struct lo_status {
 uint32_t abi,bytes,build,event,generation,error,module_count;
 uint32_t proof_generation,inact_claim,act_claim;
 uint32_t worker_generation,started_ms,barrier_attempt_epoch,barrier_verified_epoch,inact_sends,act_sends,exit_drained;
 uint32_t bootstrap_state,bootstrap_barrier;
 uint32_t module_epoch[LO_MAX_MODULES];
 uint32_t pause_result[LO_MAX_MODULES];
 uint32_t resume_result[LO_MAX_MODULES];
 uint32_t bootstrap_result[LO_MAX_MODULES];
 struct lp_status modules[LO_MAX_MODULES];
 struct bp_report barrier;
};
struct lo_control {
 struct lo_config cfg;
 uint32_t initialized,request,error,proof_generation,inact_claim,act_claim;
 uint32_t module_epoch[LO_MAX_MODULES];
 uint32_t pause_result[LO_MAX_MODULES];
 uint32_t resume_result[LO_MAX_MODULES];
 struct lo_status status;
 uint32_t barrier_pending_epoch,worker_event,handoff_sealed,bootstrap_state;
};
#define LO_EXPORT __attribute__((visibility("default")))
LO_EXPORT int lo_init(struct lo_control*,const struct lo_config*);
LO_EXPORT int lo_bootstrap_arm(struct lo_control*);
LO_EXPORT int lo_event(struct lo_control*,uint32_t);
LO_EXPORT int lo_adopt(struct lo_control*,uint32_t packed_request);
LO_EXPORT int lo_close(struct lo_control*);
LO_EXPORT int lo_abort(struct lo_control*);
LO_EXPORT int lo_tick(struct lo_control*,uint32_t);
LO_EXPORT int lo_report(const struct lo_control*,struct lo_status*);
#endif
