#ifndef A7R_PAYLOAD_LOADER_H
#define A7R_PAYLOAD_LOADER_H
#include <stdint.h>
#include "../../include/a7r_payload_abi.h"

/* Bounded step-driven post-READY payload autoloader running on the existing
 * boot-owner worker thread. Breaks the owner/payload SHA-256 hash cycle via
 * an external 128-byte A7PBM001 manifest. Optional payload errors are isolated
 * to diagnostics and never trigger base-runtime rollback. */
enum pl_stage {
 PL_IDLE=0, PL_REVOKED=1, PL_VERIFY_FAILED=2,
 PL_LOAD_FAILED=3, PL_RESOLVE_FAILED=4, PL_ENTRY_RETURNED=5,
 PL_SAFE_BUSY=6, PL_BUSY_EXHAUSTED=7, PL_PREPARING=8,
 PL_PREPARING_EXHAUSTED=9, PL_CANCEL_UNKNOWN=10, PL_VERIFYING=11,
 PL_VERIFY_EXHAUSTED=12, PL_VERIFY_CANCEL_UNKNOWN=13,
 PL_ACTIVATION_PENDING=14, PL_ACTIVATION_EXHAUSTED=15,
 PL_NO_MANIFEST=16
};

#define PL_VERIFY_FAILED_RESULT 0
#define PL_VERIFY_DONE 1
#define PL_VERIFY_MORE 2
#define PL_VERIFY_ABSENT 3

#define PL_MAX_VERIFY_STEPS 128u
#define PL_ENTRY_SAFE_BUSY A7R_PAYLOAD_SAFE_BUSY
#define PL_ENTRY_PREPARING A7R_PAYLOAD_PREPARING
#define PL_ENTRY_CANCELLED A7R_PAYLOAD_CANCELLED
#define PL_ENTRY_ACTIVATION_PENDING A7R_PAYLOAD_ACTIVATION_PENDING

#define PL_MAX_ACTIVATION_RESULTS 50u
#define PL_MAX_SAFE_BUSY_RESULTS 50u
#define PL_MAX_PREPARING_RESULTS 2048u

typedef a7r_payload_entry_fn pl_entry;

struct pl_report {
 uint32_t abi, bytes, attempted, stage, host_pid, entered, closed,
          close_uncertain, entry_result, eligibility_lost,
          attempts, entry_calls, safe_busy_results, preparing_results,
          cancel_calls, cancel_result, verify_calls, verify_more_results,
          verify_cancel_calls, verify_cancel_result,
          activation, accepted_activation, queue_activation, queue_results,
          activation_reentries, known_payload, replay_forbidden;
};

struct pl_port {
 void *context;
 int (*eligible)(void *, uint32_t *host_pid);
 int (*verify_protected_artifact)(void *);
 void *(*load_verified)(void *);
 pl_entry (*resolve_verified_entry)(void *, void *handle);
 int (*close_owned)(void *, void *handle);
 int (*cancel_verification)(void *);
 int (*activation)(void *, uint32_t *host_pid, uint32_t *packed_request);
 int (*resolve_revoked)(void *);
};

void pl_init(struct pl_report *);
int pl_step(struct pl_report *, const struct pl_port *);
#endif
