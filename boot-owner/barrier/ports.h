#ifndef A7R_NATIVE_BARRIER_PORTS_H
#define A7R_NATIVE_BARRIER_PORTS_H
#include "../platform/platform.h"
#include "probe.h"
struct nb_config {struct np_context *platform;int(*ioctl_one)(int,unsigned long,...);int*(*errno_address)(void);int(*local_id)(unsigned,unsigned,uintptr_t);int(*policy)(uint32_t*);void(*delay)(void);};
struct nb_status {uint32_t calls,last_op,last_rc,error,reply_sid,source_sid,retained,initialized;};
int nb_bind(const struct nb_config*);
const struct bp_ports*nb_ports(void);
#endif
