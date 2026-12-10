/* Host ASan/UBSan test for boot-guard/monitor.c, owner_report_cache.c, and query.c. */
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fixture_fstat(int fd, struct stat *s) {
 int rc = fstat(fd, s);
 if (!rc) { s->st_uid = 0; s->st_gid = 0; }
 return rc;
}

#define fstat fixture_fstat
#include "../boot-guard/monitor.c"
#undef fstat

#include "../boot-owner/core/owner_report_cache.c"

long query_mock_syscall(long op, ...);
void *query_mock_dlopen(const char *path, int mode);
void *query_mock_dlsym(void *handle, const char *symbol);
int query_mock_dlclose(void *handle);

#define syscall query_mock_syscall
#define dlopen query_mock_dlopen
#define dlsym query_mock_dlsym
#define dlclose query_mock_dlclose
#include "../boot-owner/core/query.c"
#undef syscall
#undef dlopen
#undef dlsym
#undef dlclose

static struct owner_report_cache global_cache;
static int mock_dlopen_ok = 1;

long query_mock_syscall(long op, ...) {
 assert(op == 20);
 return 151;
}

static int mock_report_fn(uint32_t *out, unsigned bytes) {
 return owner_report_cache_report(&global_cache, out, bytes);
}

void *query_mock_dlopen(const char *path, int mode) {
 assert(!strcmp(path, A7R_BOOT_OWNER_PATH) && mode == 6);
 return mock_dlopen_ok ? (void *)0x55aa : 0;
}

void *query_mock_dlsym(void *handle, const char *symbol) {
 assert(handle == (void *)0x55aa && !strcmp(symbol, "A7R_Lifecycle_Report"));
 return (void *)mock_report_fn;
}

int query_mock_dlclose(void *handle) {
 assert(handle == (void *)0x55aa);
 return 0;
}

static int ready_proc_ok(void *ctx, uint32_t pid, uint64_t start) {
 (void)ctx;
 return pid == 151 && start == 106;
}

static void write_rec(int dir, const char *name, const struct gx_record *r) {
 int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
 assert(fd >= 0);
 assert(write(fd, r, sizeof *r) == (ssize_t)sizeof *r);
 assert(!close(fd));
}

int main(void) {
 umask(0);
 unsigned checks = 0;
 #define CK(x) do { checks++; assert(x); } while (0)

 /* 1. gm_failure_name strict hex-UUID validation (no uninitialized reads on error) */
 char name[64];
 memset(name, 0x7f, sizeof name);
 CK(gm_failure_name(name, sizeof name, "aaaaaaaa-1111-2222-3333-444444444444") == 0);
 CK(!strcmp(name, "failure-aaaaaaaa-1111-2222-3333-444444444444.bin"));
 CK(gm_failure_name(name, 48, "aaaaaaaa-1111-2222-3333-444444444444") == -1);
 CK(gm_failure_name(name, sizeof name, "AAAAAAAA-1111-2222-3333-444444444444") == -1);
 CK(gm_failure_name(name, sizeof name, "gaaaaaaa-1111-2222-3333-444444444444") == -1);
 CK(gm_failure_name(name, sizeof name, "../../etc/passwd-2222-3333-444444444444") == -1);
 CK(gm_failure_name(name, sizeof name, "aaaaaaaa_1111-2222-3333-444444444444") == -1);
 CK(gm_failure_name(name, sizeof name, "aaaaaaaa-1111-2222-3333-444444444444x") == -1);

 /* 2. gm_arm & gm_poll end-to-end authenticated failure detection */
 char tpl[] = "/tmp/a7r-mon-test-XXXXXX";
 char *root = mkdtemp(tpl);
 CK(root != 0);
 int dir = open(root, O_RDONLY | O_DIRECTORY);
 CK(dir >= 0);

 struct gx_config cfg = {
  .ready_build = 0x3120b001u,
  .ready_process = ready_proc_ok,
 };
 cfg.nonce[0] = 0x42;
 cfg.candidate[0] = 0x99;
 strcpy(cfg.boot, "aaaaaaaa-1111-2222-3333-444444444444");

 struct gm_monitor mon = {0};
 CK(gm_arm(&mon, dir, &cfg) == -1 && mon.error == 1);

 struct gx_record rdy = {.abi = 1, .bytes = 256, .seq = 1, .phase = GX_READY, .code = cfg.ready_build, .pid = 151};
 memcpy(rdy.magic, "A7GXST01", 8);
 memcpy(rdy.nonce, cfg.nonce, 16);
 memcpy(rdy.candidate, cfg.candidate, 32);
 memcpy(rdy.boot, cfg.boot, 40);
 uint64_t start = 106;
 memcpy(rdy.extra, &start, 8);
 gx_seal(&rdy);
 write_rec(dir, "ready.bin", &rdy);

 memset(&mon, 0, sizeof mon);
 CK(gm_arm(&mon, dir, &cfg) == 0 && mon.armed == 1);
 uint32_t ferr = 0xdeadbeefu;
 CK(gm_poll(&mon, dir, &cfg, &ferr) == 0 && ferr == 0);

 /* Forged wrong-PID failure record must return -1 (uncertain/malformed) */
 struct gx_record fl = rdy;
 fl.phase = GX_FAILURE;
 fl.pid = 999;
 uint32_t code39 = 39;
 memcpy(fl.extra + 8, &code39, 4);
 gx_seal(&fl);
 write_rec(dir, name, &fl);
 CK(gm_poll(&mon, dir, &cfg, &ferr) == -1);
 CK(!unlinkat(dir, name, 0));

 /* Valid authenticated GX_FAILURE returns 1 and exact error code */
 fl.pid = 151;
 gx_seal(&fl);
 write_rec(dir, name, &fl);
 CK(gm_poll(&mon, dir, &cfg, &ferr) == 1 && ferr == 39);
 CK(!unlinkat(dir, name, 0) && !unlinkat(dir, "ready.bin", 0) && !close(dir) && !rmdir(root));

 /* 3. owner_report_cache seqlock publish/report & generation wraparound */
 uint32_t frame[OWNER_REPORT_WORDS], snap[OWNER_REPORT_WORDS];
 CK(owner_report_cache_report(&global_cache, snap, OWNER_REPORT_BYTES) == 1);
 CK(owner_report_cache_publish(&global_cache, frame, 128) == -1);
 for (unsigned i = 0; i < OWNER_REPORT_WORDS; i++) frame[i] = 0xa7000000u ^ i;
 global_cache.generation = UINT32_MAX;
 CK(owner_report_cache_publish(&global_cache, frame, OWNER_REPORT_BYTES) == 0);
 CK(global_cache.generation == 2u);
 CK(owner_report_cache_report(&global_cache, snap, OWNER_REPORT_BYTES) == 0);
 CK(!memcmp(frame, snap, OWNER_REPORT_BYTES));

 /* 4. query.c (commandBF10) unaligned input buffer safety under UBSan */
 uint8_t raw_in[64 + 3];
 memset(raw_in, 0, sizeof raw_in);
 uint8_t *unaligned = raw_in + 1; /* intentionally 4n+1 misaligned */
 memcpy(unaligned, "A7BFQ001", 8);
 unaligned[8] = 1;
 unaligned[12] = 151;

 struct packet pkt = {.input = unaligned, .size = 64, .capacity = 64};
 CK(commandBF10(&pkt) == 1);
 CK(pkt.output != 0 && pkt.length == OWNER_REPORT_BYTES && pkt.freefn == free);
 CK(!memcmp(pkt.output, frame, OWNER_REPORT_BYTES));
 pkt.freefn((void *)pkt.output);

 /* Reject non-zero reserved tail, wrong PID, or unmapped owner */
 unaligned[63] = 1;
 CK(commandBF10(&pkt) == 0x81 && pkt.output == 0);
 unaligned[63] = 0;
 unaligned[12] = 152;
 CK(commandBF10(&pkt) == 0x81);
 unaligned[12] = 151;
 mock_dlopen_ok = 0;
 CK(commandBF10(&pkt) == 0x82);

 printf("MONITOR_CACHE_QUERY_TEST passed=1 checks=%u unaligned_ubsan_safe=1\n", checks);
 return 0;
}
