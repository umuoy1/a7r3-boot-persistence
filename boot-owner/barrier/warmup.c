#include "barrier_common.h"
int bp_warmup(const struct bp_ports*p,struct bp_report*r){
 r->abi=1;r->bytes=sizeof *r;r->stage=1;
 if(p->policy(r->before)||(r->before[0]|r->before[1]|r->before[2]|r->before[3]))return bp_fail(r,1,0);
 r->stage=2;if(bp_create(p,r,0x2b,&r->reply_sid)||bp_create(p,r,0x29,&r->source_sid))return -1;
 const uint32_t loop[8]={0x31425041,1,2,3,4,5,6,7};r->stage=3;
 if(bp_send(p,r,r->reply_sid,r->reply_sid,loop)||bp_poll(p,r,r->reply_sid,loop)||bp_empty(p,r))return -1;
 r->loop_ok=1;
 uint32_t notify[4];if(p->policy(notify)||!bp_eq(notify,r->before,16))return bp_fail(r,12,0);
 const uint32_t q[8]={r->reply_sid,0xa0a0a0a0,0x00200001,20,32,0x02052004,0x0001000c,2};
 const uint32_t a[8]={0,0xa0a0a0a0,0x00200001,20,32,0x82052004,0x0001000c,0xe002};
 r->stage=4;if(bp_send(p,r,0x58003f,r->source_sid,q))return -1;
 r->stage=5;if(bp_poll(p,r,0x58003f,a))return -1;
 r->barrier_ok=1;
 r->stage=6;if(bp_empty(p,r))return -1;
 int policy_rc=p->policy(r->after);
 if(policy_rc)return bp_fail(r,16,policy_rc);
 if(r->after[0]!=1||r->after[1]!=0x6467d1b0||r->after[2]||r->after[3])return bp_fail(r,17,0);
 r->notify_unchanged=0;
 r->stage=7;int rc;r->delete_calls++;rc=p->id(0x4b,0,r->reply_sid);if(rc)return bp_fail(r,14,rc);r->reply_sid=0;
 r->delete_calls++;rc=p->id(0x49,0,r->source_sid);if(rc)return bp_fail(r,15,rc);r->source_sid=0;r->retained_ids=0;r->stage=8;return 0;
}
