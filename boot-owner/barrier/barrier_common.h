#ifndef A7R_BARRIER_COMMON_H
#define A7R_BARRIER_COMMON_H
#include "probe.h"
static inline int bp_eq(const void*a,const void*b,unsigned n){const uint8_t*x=a,*y=b;uint32_t d=0;while(n--)d|=*x++^*y++;return !d;}
static inline void bp_copy(void*a,const void*b,unsigned n){uint8_t*x=a;const uint8_t*y=b;while(n--)*x++=*y++;}
static inline int bp_fail(struct bp_report*r,unsigned e,int rc){r->error=e;r->last_rc=(uint32_t)rc;r->retained_ids=(r->reply_sid?1:0)+(r->source_sid?1:0);return -1;}
static inline int bp_create(const struct bp_ports*p,struct bp_report*r,unsigned kind,uint32_t*out){
 struct{uint32_t a,id,b;}v={0x13579bdf,0,0x2468ace0};
 int rc=p->id(kind,0xdc,(uintptr_t)&v.id);*out=v.id;
 if(rc)return bp_fail(r,2,rc);
 if(v.a!=0x13579bdf||v.b!=0x2468ace0||(v.id>>16)!=0xdc||(v.id&0x7fff)<0x6000||(v.id&0x7fff)>=0x7000||!!(v.id&0x8000)!=(kind==0x29))return bp_fail(r,3,0);
 return 0;
}
static inline int bp_poll(const struct bp_ports*p,struct bp_report*r,uint32_t source,const uint32_t*expect){
 for(unsigned i=0;i<100;i++){
  void*m=0;r->receive_calls++;int rc=p->recv(r->reply_sid,&m,0);r->last_rc=(uint32_t)rc;
  if(rc==-1022&&!m){p->delay();continue;}
  r->held_message=(uint32_t)(uintptr_t)m;r->held_destination=r->reply_sid;
  if(rc||!m||((uintptr_t)m&3))return bp_fail(r,6,rc);
  int n=p->size(m);r->reply_capacity=(uint32_t)n;if(n<32||n>8192)return bp_fail(r,7,n);
  r->reply_source=((uint32_t*)m)[-1];bp_copy(r->reply,m,32);int good=r->reply_source==source&&bp_eq(m,expect,32);
  r->free_calls++;rc=p->free(r->reply_sid,m);if(rc)return bp_fail(r,8,rc);
  r->held_message=r->held_destination=0;if(!good)return bp_fail(r,9,0);return 0;
 }
 return bp_fail(r,10,-1022);
}
static inline int bp_empty(const struct bp_ports*p,struct bp_report*r){
 void*m=0;r->receive_calls++;int rc=p->recv(r->reply_sid,&m,0);
 if(rc==-1022&&!m)return 0;
 r->held_message=(uint32_t)(uintptr_t)m;r->held_destination=r->reply_sid;return bp_fail(r,11,rc);
}
static inline int bp_send(const struct bp_ports*p,struct bp_report*r,uint32_t dest,uint32_t source,const uint32_t*frame){
 void*m=0;int rc=p->alloc(dest,&m,32,0);
 r->held_message=(uint32_t)(uintptr_t)m;r->held_destination=dest;
 if(rc||!m||((uintptr_t)m&3))return bp_fail(r,4,rc);
 ((uint32_t*)m)[-1]=source;bp_copy(m,frame,32);
 r->send_calls++;rc=p->send(dest,m);if(rc)return bp_fail(r,5,rc);
 r->held_message=r->held_destination=0;return 0;
}
#endif
