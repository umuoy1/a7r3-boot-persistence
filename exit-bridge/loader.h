#ifndef A7R_LATE_EXIT_LOADER_H
#define A7R_LATE_EXIT_LOADER_H
#include "../boot-owner/platform/platform.h"
struct late_status {uint32_t stage,error,pins,armed;};
/* Arm DT_FINI teardown ordering bridge before activating runtime lifecycle. */
int late_open(struct np_context*);
const struct late_status*late_report(void);
#endif
