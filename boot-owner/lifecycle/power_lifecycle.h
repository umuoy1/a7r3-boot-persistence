#ifndef A7R_POWER_LIFECYCLE_H
#define A7R_POWER_LIFECYCLE_H
#include "admission.h"
enum {LP_ACTIVE,LP_CLOSING,LP_PARKED,LP_WAKING,LP_FAULT};
enum {LP_OK,LP_BUSY,LP_ALREADY,LP_STALE,LP_STATE,LP_ERROR};
struct lp_control {
 struct adm_gate gate;
 uint32_t request_lock,epoch,phase,error,pauses,resumes,resume_word;
};
struct lp_status {
 uint32_t abi,bytes,build,phase,epoch,error,word,revokes,commits,rejected,pauses,resumes;
 uint32_t worker_epoch,wake_epoch,pending_work,pending_registration,local_drained,native_quiet,retained_resources,reserved;
};
_Static_assert(sizeof(struct lp_status)==80,"generic power status ABI");
struct a7r_power_api {
 uint32_t abi,bytes,build;
 int(*pause)(const uint8_t*,uint32_t);
 int(*resume)(const uint8_t*,uint32_t);
 int(*query)(const uint8_t*,struct lp_status*);
};
int lp_pause(struct lp_control*,uint32_t);
int lp_resume(struct lp_control*,uint32_t);
uint32_t lp_phase(const struct lp_control*);
uint32_t lp_epoch(const struct lp_control*);
int lp_closed(const struct lp_control*);
int lp_park(struct lp_control*,uint32_t);
int lp_open(struct lp_control*,uint32_t);
void lp_fault(struct lp_control*,uint32_t);
void lp_report(const struct lp_control*,struct lp_status*);
#endif
