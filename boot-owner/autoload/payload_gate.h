#ifndef A7R_PAYLOAD_GATE_H
#define A7R_PAYLOAD_GATE_H
#include "../lifecycle/owner.h"
struct payload_owner_now {
 uint32_t request,phase,ready,stop,error,final_requested,ingress_error,prepared;
 uint32_t owner_error,bootstrap_error,bootstrap_ready,bootstrap_state,act_claim,host_pid;
};
int payload_owner_gate(
 const struct payload_owner_now *before,
 const struct payload_owner_now *after,
 const struct lo_status *status
);
#endif
