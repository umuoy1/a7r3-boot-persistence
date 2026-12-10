/* Host ASan/UBSan E2E test for standalone runtime_host + dynamic payload hooks. */
#include "../boot-owner/core/runtime_host.h"
#include "../boot-owner/autoload/payload_gate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct rh_context host;
static struct bg_control bootstrap;
static unsigned checks, who = 77, native_phase = 2, pending = 0, sends = 0;

#define C(x) do { assert(x); checks++; } while (0)

static uint32_t tid_fn(void *x) { (void)x; return who; }
static int ns_fn(void *x, uint32_t cmd, struct lo_im_state *p) {
    (void)x;
    C(cmd == 0x940122 || cmd == 0x940123);
    *p = (struct lo_im_state){158, 0x123400, 0xfffe, 0x20000003, native_phase, pending};
    return 0;
}
static int send_fn(void *x, uint32_t cmd, uint32_t mid) {
    (void)x;
    C(who == 77 && mid == 0xfffe && (cmd == 0x940122 || cmd == 0x940123));
    sends++;
    return 0;
}
static int barrier_fn(void *x, struct bp_report *p) {
    (void)x;
    C(who == 77 && lp_phase(&host.control) == LP_PARKED);
    memset(p, 0, sizeof *p);
    p->abi = 1;
    p->bytes = sizeof *p;
    p->stage = 8;
    p->barrier_ok = p->notify_unchanged = 1;
    return 0;
}

struct hook_fixture {
    unsigned pauses, resumes, drain_countdown, exit_countdown;
    int drain_fault, exit_fault;
    uint32_t last_pause_epoch, last_resume_epoch;
};

static void fx_pause(void *ctx, uint32_t ep) {
    struct hook_fixture *f = ctx;
    f->pauses++;
    f->last_pause_epoch = ep;
}
static int fx_quiescent(void *ctx, uint32_t ep) {
    struct hook_fixture *f = ctx;
    (void)ep;
    if (f->drain_fault) return -1;
    if (f->drain_countdown) { f->drain_countdown--; return 0; }
    return 1;
}
static void fx_resume(void *ctx, uint32_t ep) {
    struct hook_fixture *f = ctx;
    f->resumes++;
    f->last_resume_epoch = ep;
}
static int fx_exit(void *ctx) {
    struct hook_fixture *f = ctx;
    if (f->exit_fault) return -1;
    if (f->exit_countdown) { f->exit_countdown--; return 1; }
    return 0;
}

static void boot_standalone(void) {
    static const uint8_t id[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7};
    memset(&host, 0, sizeof host);
    memset(&bootstrap, 0, sizeof bootstrap);
    who = 77;
    native_phase = 2;
    pending = sends = 0;
    C(rh_open(&host, 158, 77, id) == 0);
    C(bg_event(&bootstrap, LO_INIT, 66) == LO_OK);
    struct lo_config q;
    memset(&q, 0, sizeof q);
    q.port = (struct lo_ports){&host, tid_fn, ns_fn, send_fn, barrier_fn};
    q.pid = 158;
    q.im_tid = 66;
    q.worker_tid = 77;
    q.descriptor = 0x123400;
    q.module_count = 1;
    q.modules[0].api = rh_power_api();
    memcpy(q.modules[0].id, id, 16);
    C(bg_prepare(&bootstrap, &q) == BG_OK);
    C(rh_start(&host, &bootstrap) == 0);
    C(bg_tick(&bootstrap, 1) == LO_PENDING && !bootstrap.ready);
    C(bg_tick(&bootstrap, 2) == LO_PENDING && !bootstrap.ready);
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_ACTIVE);
    C(bg_tick(&bootstrap, 3) == LO_OK && bootstrap.ready);
}

int main(void) {
    /* Case 1: Pure standalone boot, power cycle, payload_owner_gate, and EXIT with ZERO payload */
    boot_standalone();
    struct lo_status st;
    C(lo_report(&bootstrap.ingress.owner, &st) == LO_OK);
    struct payload_owner_now snap = {
        .request = bootstrap.ingress.owner.request, .phase = 22, .ready = 1,
        .prepared = 1, .bootstrap_ready = 1,
        .bootstrap_state = bootstrap.ingress.owner.bootstrap_state,
        .act_claim = bootstrap.ingress.owner.act_claim, .host_pid = 158
    };
    C(payload_owner_gate(&snap, &snap, &st) == 1);

    who = 66;
    C(bg_event(&bootstrap, LO_INACT, 66) == LO_PENDING);
    who = 77;
    native_phase = 3;
    pending = 1;
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_PARKED);
    C(bg_tick(&bootstrap, 10) == LO_PENDING && sends == 0);
    C(bg_tick(&bootstrap, 11) == LO_OK && sends == 1);

    who = 66;
    C(bg_event(&bootstrap, LO_SUS, 66) == LO_OK);
    C(bg_event(&bootstrap, LO_RES, 66) == LO_OK);
    C(bg_event(&bootstrap, LO_ACT, 66) == LO_PENDING);
    who = 77;
    native_phase = 5;
    pending = 1;
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_ACTIVE);
    C(bg_tick(&bootstrap, 20) == LO_OK && sends == 2);
    C(bg_tick(&bootstrap, 21) == LO_OK);

    who = 66;
    C(lo_event(&bootstrap.ingress.owner, LO_EXIT) == LO_PENDING);
    who = 77;
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_PARKED);
    C(lo_tick(&bootstrap.ingress.owner, 30) == LO_PENDING);
    C(lo_tick(&bootstrap.ingress.owner, 31) == LO_OK);
    C(lo_report(&bootstrap.ingress.owner, &st) == LO_OK && st.exit_drained == 1);
    C(rh_finish(&host, &st) == 0);

    /* Case 2: Dynamic payload hooks registration, multi-step drain, wakeup & multi-step exit */
    boot_standalone();
    struct hook_fixture fx = {.drain_countdown = 2, .exit_countdown = 2};
    struct a7r_payload_hooks hk = {
        .abi = A7R_PAYLOAD_HOOKS_ABI,
        .bytes = sizeof hk,
        .context = &fx,
        .on_pause = fx_pause,
        .is_quiescent = fx_quiescent,
        .on_resume = fx_resume,
        .on_exit = fx_exit
    };
    int dummy_pin = 1;
    C(rh_register_hooks(&host, &dummy_pin, &hk) == 0);
    C(rh_register_hooks(&host, &dummy_pin, &hk) == -1); /* single registration only */

    who = 66;
    C(bg_event(&bootstrap, LO_INACT, 66) == LO_PENDING);
    who = 77;
    C(fx.pauses == 1 && fx.last_pause_epoch == 2);
    C(rh_power_api()->pause(host.instance_id, 2) == LP_ALREADY && fx.pauses == 1);
    struct rh_status hs = {0};
    rh_snapshot_status(&host, &hs);
    C(hs.stage == 2 && hs.hooks_registered == 1 && hs.pause_callbacks == 1);
    native_phase = 3;
    pending = 1;
    C(rh_tick(&host) == 1 && lp_phase(&host.control) == LP_CLOSING);
    C(bg_tick(&bootstrap, 10) == LO_PENDING && sends == 0);
    C(rh_tick(&host) == 1 && lp_phase(&host.control) == LP_CLOSING);
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_PARKED);
    C(bg_tick(&bootstrap, 11) == LO_PENDING && sends == 0);
    C(bg_tick(&bootstrap, 12) == LO_OK && sends == 1);

    who = 66;
    C(bg_event(&bootstrap, LO_ACT, 66) == LO_PENDING);
    who = 77;
    native_phase = 5;
    pending = 1;
    C(rh_tick(&host) == 0 && fx.resumes == 1 && fx.last_resume_epoch == 2);
    C(bg_tick(&bootstrap, 20) == LO_OK && sends == 2);
    C(bg_tick(&bootstrap, 21) == LO_OK);

    who = 66;
    C(lo_event(&bootstrap.ingress.owner, LO_EXIT) == LO_PENDING);
    who = 77;
    C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_PARKED);
    C(lo_tick(&bootstrap.ingress.owner, 30) == LO_PENDING);
    C(lo_tick(&bootstrap.ingress.owner, 31) == LO_OK);
    C(lo_report(&bootstrap.ingress.owner, &st) == LO_OK && st.exit_drained == 1);
    C(rh_finish(&host, &st) == 1);
    C(rh_finish(&host, &st) == 1);
    C(rh_finish(&host, &st) == 0 && host.s.payload_exited == 1);

    /* Case 3: Fatal payload drain error surfaces fail-closed (-1) */
    boot_standalone();
    memset(&fx, 0, sizeof fx);
    fx.drain_fault = 1;
    C(rh_register_hooks(&host, &dummy_pin, &hk) == 0);
    who = 66;
    C(bg_event(&bootstrap, LO_INACT, 66) == LO_PENDING);
    who = 77;
    C(rh_tick(&host) == -1 && lp_phase(&host.control) == LP_FAULT);
    C(bg_tick(&bootstrap, 10) == LO_ERROR);

    /* Case 4: Cold battery-pull pre-prepare LO_INACT -> LO_SUS -> LO_RES -> LO_ACT on runtime_host */
    {
        static const uint8_t id[16] = {7, 7, 7, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        memset(&host, 0, sizeof host);
        memset(&bootstrap, 0, sizeof bootstrap);
        who = 77; native_phase = 3; pending = 1; sends = 0;
        C(rh_open(&host, 158, 77, id) == 0);
        C(bg_event(&bootstrap, LO_INIT, 66) == LO_OK);
        who = 66;
        C(bg_event(&bootstrap, LO_INACT, 66) == LO_PENDING);
        who = 77;
        struct lo_config q;
        memset(&q, 0, sizeof q);
        q.port = (struct lo_ports){&host, tid_fn, ns_fn, send_fn, barrier_fn};
        q.pid = 158; q.im_tid = 66; q.worker_tid = 77; q.descriptor = 0x123400;
        q.module_count = 1; q.modules[0].api = rh_power_api();
        memcpy(q.modules[0].id, id, 16);
        C(bg_prepare(&bootstrap, &q) == BG_OK);
        C(rh_start(&host, &bootstrap) == 0);
        C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_PARKED);
        C(bg_tick(&bootstrap, 1) == LO_PENDING && sends == 0 && !bootstrap.ready);
        C(bg_tick(&bootstrap, 2) == LO_OK && sends == 1 && !bootstrap.ready);
        who = 66;
        C(bg_event(&bootstrap, LO_SUS, 66) == LO_OK);
        C(bg_event(&bootstrap, LO_RES, 66) == LO_OK);
        native_phase = 5; pending = 1;
        C(bg_event(&bootstrap, LO_ACT, 66) == LO_PENDING);
        who = 77;
        C(bg_tick(&bootstrap, 3) == LO_OK && sends == 2);
        C(rh_tick(&host) == 0 && lp_phase(&host.control) == LP_ACTIVE);
        C(bg_tick(&bootstrap, 4) == LO_OK && bootstrap.ready);
    }

    printf("RUNTIME_HOST_TEST checks=%u cases=4 failures=0\n", checks);
    return 0;
}
