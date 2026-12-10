/* Minimal business-free reference payload for a7r3-boot-persistence.
 *
 * Demonstrates:
 *   1. Exporting A7R_Payload_Entry(borrowed_handle, host_pid) for A7PBM001
 *      manifest verification and automatic cold-boot / LO_ACT activation.
 *   2. Acquiring an independent RTLD_NOW | RTLD_NOLOAD self-pin (cleaned up
 *      on error) before registering lifecycle hooks.
 *   3. Registering synchronous pause/quiescent/resume/exit lifecycle hooks
 *      with liba7r_boot_owner.so via A7R_Lifecycle_RegisterPayloadHooks.
 *   4. Recording a volatile RAM heartbeat (/tmp/a7r-payload-heartbeat.bin)
 *      without mutating any stock subsystem or persistent flash state.
 */
#include "../../include/a7r_payload_abi.h"

#if !defined(PAYLOAD_HOST_TEST)
extern long syscall(long, ...);
extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern int dlclose(void *);
#define RTLD_MODE_NOLOAD 6
#define O_PAYLOAD_HEARTBEAT 0x88241 /* O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC on Sony ARM */
#endif

struct payload_heartbeat {
    uint32_t magic;
    uint32_t abi;
    uint32_t host_pid;
    uint32_t activations;
    uint32_t pauses;
    uint32_t resumes;
    uint32_t last_epoch;
    uint32_t state;
};

enum {
    PAYLOAD_STATE_IDLE = 0,
    PAYLOAD_STATE_ACTIVE = 1,
    PAYLOAD_STATE_PAUSED = 2,
    PAYLOAD_STATE_EXITED = 3
};

static void *self_pin;
static uint32_t initialized;
static struct payload_heartbeat hb = {
    .magic = 0x31424850u, /* "PHB1" */
    .abi = 1u
};

static void write_heartbeat(void) {
#if !defined(PAYLOAD_HOST_TEST)
    int fd = (int)syscall(5, "/tmp/a7r-payload-heartbeat.bin", O_PAYLOAD_HEARTBEAT, 0600);
    if (fd >= 0) {
        syscall(4, fd, &hb, (unsigned)sizeof(hb));
        syscall(6, fd);
    }
#endif
}

static void on_pause(void *ctx, uint32_t next_epoch) {
    struct payload_heartbeat *s = ctx;
    __atomic_store_n(&s->last_epoch, next_epoch, __ATOMIC_RELAXED);
    __atomic_fetch_add(&s->pauses, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&s->state, PAYLOAD_STATE_PAUSED, __ATOMIC_RELEASE);
}

static int is_quiescent(void *ctx, uint32_t epoch) {
    struct payload_heartbeat *s = ctx;
    (void)epoch;
    return __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == PAYLOAD_STATE_PAUSED ? 1 : 0;
}

static void on_resume(void *ctx, uint32_t epoch) {
    struct payload_heartbeat *s = ctx;
    __atomic_store_n(&s->last_epoch, epoch, __ATOMIC_RELAXED);
    __atomic_fetch_add(&s->resumes, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&s->state, PAYLOAD_STATE_ACTIVE, __ATOMIC_RELEASE);
    write_heartbeat();
}

static int on_exit(void *ctx) {
    struct payload_heartbeat *s = ctx;
    __atomic_store_n(&s->state, PAYLOAD_STATE_EXITED, __ATOMIC_RELEASE);
    write_heartbeat();
    return 0;
}

static const struct a7r_payload_hooks hooks = {
    .abi = A7R_PAYLOAD_HOOKS_ABI,
    .bytes = sizeof(struct a7r_payload_hooks),
    .context = &hb,
    .on_pause = on_pause,
    .is_quiescent = is_quiescent,
    .on_resume = on_resume,
    .on_exit = on_exit
};

__attribute__((visibility("default")))
int A7R_Payload_Entry(void *borrowed_handle, uint32_t host_pid) {
    if (!borrowed_handle) return -1;
    if (host_pid == 0) return (int)A7R_PAYLOAD_CANCELLED;
    if (host_pid < 2) return -1;

    if (!__atomic_load_n(&initialized, __ATOMIC_ACQUIRE)) {
#if !defined(PAYLOAD_HOST_TEST)
        void *pin = dlopen(A7R_PAYLOAD_DSO_PATH, RTLD_MODE_NOLOAD);
        if (!pin) return -1;
        void *owner = dlopen(A7R_BOOT_OWNER_PATH, RTLD_MODE_NOLOAD);
        if (!owner) {
            dlclose(pin);
            return -1;
        }
        a7r_register_payload_hooks_fn reg =
            (a7r_register_payload_hooks_fn)dlsym(owner, "A7R_Lifecycle_RegisterPayloadHooks");
        int rc = reg ? reg(pin, &hooks) : -1;
        int close_rc = dlclose(owner);
        if (rc != 0 || close_rc != 0) {
            if (rc != 0) dlclose(pin);
            return -1;
        }
        self_pin = pin;
#else
        self_pin = borrowed_handle;
#endif
        hb.host_pid = host_pid;
        __atomic_store_n(&hb.state, PAYLOAD_STATE_ACTIVE, __ATOMIC_RELEASE);
        __atomic_store_n(&initialized, 1u, __ATOMIC_RELEASE);
    }

    __atomic_fetch_add(&hb.activations, 1u, __ATOMIC_RELAXED);
    write_heartbeat();
    return A7R_PAYLOAD_OK;
}

#ifdef PAYLOAD_HOST_TEST
#include <assert.h>
#include <stdio.h>
int main(void) {
    int dummy = 1;
    assert(A7R_Payload_Entry(0, 151) == -1);
    assert(A7R_Payload_Entry(&dummy, 0) == (int)A7R_PAYLOAD_CANCELLED);
    assert(A7R_Payload_Entry(&dummy, 1) == -1);
    assert(A7R_Payload_Entry(&dummy, 151) == A7R_PAYLOAD_OK);
    assert(hb.host_pid == 151 && hb.activations == 1 && hb.state == PAYLOAD_STATE_ACTIVE);
    hooks.on_pause(hooks.context, 2);
    assert(hooks.is_quiescent(hooks.context, 2) == 1 && hb.pauses == 1);
    hooks.on_resume(hooks.context, 2);
    assert(hb.resumes == 1 && hb.state == PAYLOAD_STATE_ACTIVE);
    assert(A7R_Payload_Entry(&dummy, 151) == A7R_PAYLOAD_OK && hb.activations == 2);
    assert(hooks.on_exit(hooks.context) == 0 && hb.state == PAYLOAD_STATE_EXITED);
    puts("Minimal reference payload ABI & lifecycle hooks test passed");
    return 0;
}
#endif
