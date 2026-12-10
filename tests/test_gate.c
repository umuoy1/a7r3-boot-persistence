/* Generic N-slot cold battery-pull pre-start LO_INACT -> LO_ACT gate host test. */
#include "../boot-owner/bootstrap/bootstrap_gate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct bg_control gate;
static struct lp_control slots[LO_MAX_MODULES];
static unsigned checks, who = 77, native_phase, pending, sends, barriers;
static unsigned send_error, barrier_error, queries_busy, native_bad;
static unsigned schedule_busy_mask, inact_inside_retry;

#define C(x) do { assert(x); checks++; } while (0)

static uint32_t tid(void *p) { (void)p; return who; }

static int slot_index(const uint8_t *id) {
    if (!id || id[0] < 1 || id[0] > LO_MAX_MODULES) return -1;
    for (unsigned i = 1; i < 16; i++) if (id[i] != 0) return -1;
    return (int)(id[0] - 1);
}

static int mod_pause(const uint8_t *id, uint32_t e) {
    int idx = slot_index(id);
    C(idx >= 0);
    return lp_pause(&slots[idx], e);
}

static int mod_resume(const uint8_t *id, uint32_t e) {
    int idx = slot_index(id);
    C(idx >= 0);
    if (who == 77 && idx == 3 && inact_inside_retry) {
        inact_inside_retry = 0;
        who = 66;
        C(lo_event(&gate.ingress.owner, LO_INACT) == LO_PENDING);
        who = 77;
        native_phase = 3;
        pending = 1;
    }
    int r = lp_resume(&slots[idx], e);
    if (schedule_busy_mask & (1u << (unsigned)idx)) {
        schedule_busy_mask &= ~(1u << (unsigned)idx);
        return LP_BUSY;
    }
    return r;
}

static int mod_query(const uint8_t *id, struct lp_status *p) {
    int idx = slot_index(id);
    C(who == 77 && idx >= 0);
    if (queries_busy) return LP_BUSY;
    memset(p, 0, sizeof *p);
    p->abi = 1;
    p->bytes = sizeof *p;
    p->build = LO_MODULE_BUILD;
    lp_report(&slots[idx], p);
    p->worker_epoch = p->wake_epoch = p->epoch;
    p->local_drained = p->native_quiet = (p->phase == LP_PARKED);
    p->retained_resources = 1;
    return LP_OK;
}

static const struct a7r_power_api mod_api = {
    1, sizeof mod_api, LO_MODULE_BUILD, mod_pause, mod_resume, mod_query
};

static int ns(void *x, uint32_t cmd, struct lo_im_state *p) {
    (void)x;
    C(cmd == 0x940122 || cmd == 0x940123);
    *p = (struct lo_im_state){158, 0x123400, 0xfffe, 0x20000003, native_phase, pending};
    if (native_bad) p->descriptor++;
    return 0;
}

static int sendc(void *x, uint32_t cmd, uint32_t mid) {
    (void)x;
    C(who == 77 && mid == 0xfffe);
    C(cmd == 0x940122 || cmd == 0x940123);
    sends++;
    return (int)send_error;
}

static int barrier(void *x, struct bp_report *p) {
    (void)x;
    C(who == 77);
    for (unsigned i = 0; i < gate.ingress.owner.cfg.module_count; i++) {
        C(lp_phase(&slots[i]) == LP_PARKED);
    }
    barriers++;
    memset(p, 0, sizeof *p);
    p->abi = 1;
    p->bytes = sizeof *p;
    p->stage = 8;
    p->barrier_ok = p->notify_unchanged = 1;
    return (int)barrier_error;
}

static struct lo_config make_cfg(unsigned count) {
    struct lo_config q;
    memset(&q, 0, sizeof q);
    q.port = (struct lo_ports){0, tid, ns, sendc, barrier};
    q.pid = 158;
    q.im_tid = 66;
    q.worker_tid = 77;
    q.descriptor = 0x123400;
    q.module_count = count;
    for (unsigned i = 0; i < count; i++) {
        q.modules[i].api = &mod_api;
        q.modules[i].id[0] = (uint8_t)(i + 1);
    }
    return q;
}

static void reset_env(unsigned count, int do_prepare) {
    memset(&gate, 0, sizeof gate);
    memset(slots, 0, sizeof slots);
    for (unsigned i = 0; i < LO_MAX_MODULES; i++) adm_init(&slots[i].gate);
    native_phase = 2;
    pending = sends = barriers = send_error = barrier_error = queries_busy = native_bad = 0;
    schedule_busy_mask = inact_inside_retry = 0;
    who = 77;
    C(bg_event(&gate, LO_INIT, 100) == LO_OK);
    if (do_prepare) {
        struct lo_config q = make_cfg(count);
        C(bg_prepare(&gate, &q) == BG_OK);
    }
}

static void adopt_slot(unsigned idx) {
    unsigned bit = BG_SLOT(idx);
    C(bg_enter(&gate, bit) == BG_OK);
    C(bg_enter(&gate, bit) == BG_REJECT);
    C(bg_tick(&gate, 0) == LO_PENDING && !sends);
    memset(&slots[idx], 0, sizeof slots[idx]);
    adm_init(&slots[idx].gate);
    C(lp_pause(&slots[idx], 1) == LP_OK);
    C(bg_adopt(&gate, bit) == BG_OK);
    C(bg_adopt(&gate, bit) == BG_REJECT);
}

static void park_all(unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        if (lp_phase(&slots[i]) == LP_CLOSING) {
            C(lp_park(&slots[i], lp_epoch(&slots[i])) == LP_OK);
        }
    }
}

int main(void) {
    /* 0. Duplicate module ID rejection */
    {
        struct lo_control tmp;
        memset(&tmp, 0, sizeof tmp);
        struct lo_config bad = make_cfg(2);
        bad.modules[1].id[0] = bad.modules[0].id[0];
        C(lo_init(&tmp, &bad) == LO_INVALID);
    }

    /* 1. Normal 4-slot sequential adoption & initial bootstrap grant */
    reset_env(4, 1);
    C(bg_enter(&gate, BG_SLOT(0)) == BG_REJECT);
    C(bg_begin(&gate) == BG_OK);
    C(bg_enter(&gate, BG_SLOT(2)) == BG_REJECT);
    for (unsigned i = 0; i < 4; i++) adopt_slot(i);
    park_all(4);
    C(bg_tick(&gate, 0) == LO_PENDING && !gate.ready && !sends);
    C(bg_tick(&gate, 1) == LO_PENDING && !gate.ready);
    C(bg_tick(&gate, 2) == LO_OK && gate.ready);
    for (unsigned i = 0; i < 4; i++) C(!sends && slots[i].resumes == 1);

    /* 2. Mid-adoption LO_INACT arriving after each of the 4 slots */
    for (unsigned at = 0; at < 4; at++) {
        reset_env(4, 1);
        C(bg_begin(&gate) == BG_OK);
        for (unsigned i = 0; i < 4; i++) {
            adopt_slot(i);
            if (i == at) {
                who = 66;
                C(bg_event(&gate, LO_INACT, who) == LO_PENDING);
                who = 77;
                native_phase = 3;
                pending = 1;
            }
            if (i < 3) C(bg_tick(&gate, 0) == LO_PENDING && !sends);
        }
        park_all(4);
        C(bg_tick(&gate, 0) == LO_PENDING && !sends);
        C(bg_tick(&gate, 1) == LO_OK && sends == 1 && !gate.ready);
        for (unsigned i = 0; i < 4; i++) C(!slots[i].resumes && lp_closed(&slots[i]));
    }

    /* 3. Cold battery-pull pre-start LO_INACT -> LO_SUS -> LO_RES -> LO_ACT */
    for (unsigned early = 0; early < 2; early++) {
        reset_env(4, early == 1);
        who = 66;
        C(bg_event(&gate, LO_INACT, who) == LO_PENDING);
        who = 77;
        if (early == 0) {
            struct lo_config q = make_cfg(4);
            C(bg_prepare(&gate, &q) == BG_OK);
        }
        C(bg_begin(&gate) == BG_OK && gate.begun && !gate.ready && !sends);
        for (unsigned i = 0; i < 4; i++) adopt_slot(i);
        park_all(4);
        native_phase = 3;
        pending = 0;
        C(bg_tick(&gate, 0) == LO_PENDING && !sends && !gate.ready);
        C(bg_tick(&gate, 1) == LO_PENDING && !sends && !gate.ready);
        pending = 1;
        C(bg_tick(&gate, 2) == LO_OK && sends == 1 && !gate.ready);
        for (unsigned i = 0; i < 4; i++) C(!slots[i].resumes);
        C(bg_tick(&gate, 3) == LO_ALREADY && sends == 1 && !gate.ready);

        native_phase = 4;
        pending = 0;
        who = 66;
        C(bg_event(&gate, LO_SUS, who) == LO_OK);
        C(bg_event(&gate, LO_RES, who) == LO_OK);
        native_phase = 5;
        pending = 1;
        C(bg_event(&gate, LO_ACT, who) == LO_PENDING);
        who = 77;
        C(bg_tick(&gate, 4) == LO_OK && sends == 2 && !gate.ready);
        C(bg_tick(&gate, 5) == LO_PENDING && gate.ready && sends == 2);
        C(gate.ingress.owner.bootstrap_state == 4 && gate.ingress.owner.status.bootstrap_barrier == 0);
        C(gate.ingress.owner.proof_generation == 1 && gate.ingress.owner.inact_claim == 1 && gate.ingress.owner.act_claim == 1);
        for (unsigned i = 0; i < 4; i++) C(slots[i].resumes == 1);
        for (unsigned i = 0; i < 20; i++) C(bg_tick(&gate, 6 + i) == LO_PENDING && sends == 2 && gate.ready);
    }

    /* 4. Single-slot configuration (matching standalone runtime_host) */
    reset_env(1, 1);
    C(bg_begin(&gate) == BG_OK);
    adopt_slot(0);
    C(bg_enter(&gate, BG_SLOT(1)) == BG_REJECT);
    park_all(1);
    C(bg_tick(&gate, 0) == LO_PENDING);
    C(bg_tick(&gate, 1) == LO_PENDING);
    C(bg_tick(&gate, 2) == LO_OK && gate.ready && slots[0].resumes == 1);

    /* 5. Cross-thread LO_EXIT during adoption aborts fail-closed */
    reset_env(4, 1);
    C(bg_begin(&gate) == BG_OK);
    C(bg_enter(&gate, BG_SLOT(0)) == BG_OK);
    C(bg_event(&gate, LO_EXIT, 88) == LO_ERROR);
    C(bg_adopt(&gate, BG_SLOT(0)) == BG_FAILED && gate.accepted == BG_SLOT(0));
    C(bg_tick(&gate, 0) == LO_ERROR && !sends);
    C(bg_enter(&gate, BG_SLOT(1)) == BG_REJECT);

    printf("GENERIC_BOOTSTRAP_GATE checks=%u cases=10 failures=0\n", checks);
    return 0;
}
