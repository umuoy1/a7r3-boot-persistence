#ifndef A7R_PAYLOAD_ABI_H
#define A7R_PAYLOAD_ABI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical target paths inside the Sony A7R III (FW 3.10) root/usr namespace. */
#define A7R_BOOT_OWNER_PATH       "/usr/lib/liba7r_boot_owner.so"
#define A7R_EXIT_BRIDGE_PATH      "/usr/lib/liba7r_exit_bridge.so"
#define A7R_PAYLOAD_MANIFEST_PATH "/usr/lib/a7r_payload_manifest.bin"
#define A7R_PAYLOAD_DSO_PATH      "/usr/lib/liba7r_payload.so"
#define A7R_PAYLOAD_ENTRY_SYMBOL  "A7R_Payload_Entry"

/* Return codes for A7R_Payload_Entry(borrowed_handle, host_pid). */
#define A7R_PAYLOAD_OK                 0
#define A7R_PAYLOAD_SAFE_BUSY          0x7001u
#define A7R_PAYLOAD_PREPARING          0x7003u
#define A7R_PAYLOAD_CANCELLED          0x7004u
#define A7R_PAYLOAD_ACTIVATION_PENDING 0x7005u

/* Manifest-verified payload entrypoint invoked on the boot-owner worker thread
 * once the base runtime has reached READY and LP_ACTIVE, and re-invoked on
 * each subsequent LO_ACT power-wakeup generation.
 *
 * Parameters:
 *   borrowed_handle - Temporary dlopen() handle owned by the autoloader; closed
 *                     after this call returns. Resident payloads MUST acquire
 *                     their own independent pin via dlopen(..., RTLD_NOW | RTLD_NOLOAD)
 *                     (mode = 6) before installing callbacks, threads, or hooks.
 *   host_pid        - Verified im.elf PID (>= 2) for normal activation, or 0
 *                     when cancelling an exhausted PREPARING (0x7003) session.
 */
typedef int (*a7r_payload_entry_fn)(void *borrowed_handle, uint32_t host_pid);

/* Optional synchronous power-domain & DT_FINI teardown hooks that a resident
 * payload may register once with liba7r_boot_owner.so after pinning itself.
 */
#define A7R_PAYLOAD_HOOKS_ABI 1u

struct a7r_payload_hooks {
    uint32_t abi;
    uint32_t bytes;
    void *context;

    /* Called non-blockingly once per new pause epoch when entering INACT
     * (sleep/power-switch off) or EXIT. NOTE: Executes directly on im.elf's
     * serialized callback thread (or worker retry), potentially concurrently
     * with worker-thread callbacks. Use atomic operations and never sleep. */
    void (*on_pause)(void *context, uint32_t next_epoch);

    /* Polled on the boot-owner worker thread every 20 ms while draining toward
     * LP_PARKED. Return 1 when quiescent, 0 while still draining, < 0 on fatal
     * unrecoverable error (triggers authenticated boot-guard recovery). */
    int (*is_quiescent)(void *context, uint32_t epoch);

    /* Called on the boot-owner worker thread when transitioning into LP_ACTIVE
     * at epoch (initial bootstrap grant or post-wakeup LO_ACT). */
    void (*on_resume)(void *context, uint32_t epoch);

    /* Polled on the boot-owner worker thread during DT_FINI graceful process
     * exit after INACT/EXIT quiescence is proven and before stock framework
     * DSOs unload. Return 0 when completely retired, 1 while retiring, < 0 on error. */
    int (*on_exit)(void *context);
};

/* Function pointer types for symbols exported by liba7r_boot_owner.so
 * (resolved via dlsym on dlopen(A7R_BOOT_OWNER_PATH, RTLD_NOW | RTLD_NOLOAD)).
 */
typedef int (*a7r_register_payload_hooks_fn)(
    void *pinned_payload_handle,
    const struct a7r_payload_hooks *hooks
);
typedef int (*a7r_lifecycle_live_state_fn)(uint32_t out_words[12]);
typedef int (*a7r_lifecycle_report_fn)(uint32_t *out_words, unsigned bytes);

#ifdef __cplusplus
}
#endif

#endif /* A7R_PAYLOAD_ABI_H */
