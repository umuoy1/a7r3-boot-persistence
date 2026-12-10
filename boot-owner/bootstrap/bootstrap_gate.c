#include "bootstrap_gate.h"
static uint32_t ld(const uint32_t*p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static void st(uint32_t*p,uint32_t v){__atomic_store_n(p,v,__ATOMIC_RELEASE);}
static int worker(const struct bg_control*c){return c&&ld(&c->ingress.prepared)&&c->ingress.owner.cfg.port.tid(c->ingress.owner.cfg.port.context)==c->ingress.owner.cfg.worker_tid;}
int bg_fail(struct bg_control*c,uint32_t e){if(!c||!e)return BG_REJECT;uint32_t z=0;__atomic_compare_exchange_n(&c->error,&z,e,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);if(ld(&c->ingress.prepared))lo_abort(&c->ingress.owner);return BG_FAILED;}
int bg_prepare(struct bg_control*c,const struct lo_config*q){
 if(!c||!q||!q->module_count||q->module_count>LO_MAX_MODULES||ld(&c->begun)||ld(&c->error))return BG_REJECT;
 if(lw_prepare(&c->ingress,q)!=LO_OK)return BG_REJECT;
 st(&c->target_mask,(1u<<q->module_count)-1u);
 return lo_bootstrap_arm(&c->ingress.owner)==LO_OK?BG_OK:BG_REJECT;
}
int bg_begin(struct bg_control*c){
 if(!worker(c)||ld(&c->error)||ld(&c->ingress.error)||!ld(&c->target_mask))return BG_REJECT;
 uint32_t request=ld(&c->ingress.mailbox),e=request&7u;
 /* A queued cold-boot INACT still constructs the paused slot set. No ACK is
  * permitted before all ownership transfers and cross-core drain proof. */
 if(e!=LO_INIT&&e!=LO_ACT&&e!=LO_INACT)return BG_PENDING;
 uint32_t z=0;if(!__atomic_compare_exchange_n(&c->begun,&z,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return BG_REJECT;return BG_OK;
}
int bg_enter(struct bg_control*c,uint32_t bit){
 if(!worker(c)||!ld(&c->begun)||ld(&c->error)||ld(&c->ingress.error)||ld(&c->inflight))return BG_REJECT;
 uint32_t mask=ld(&c->accepted),target=ld(&c->target_mask);
 uint32_t want=((mask&(mask+1u))==0)?((mask+1u)&target):0;
 if(bit!=want||!bit)return BG_REJECT;
 st(&c->inflight,bit);return BG_OK;
}
int bg_adopt(struct bg_control*c,uint32_t bit){
 if(!worker(c)||!bit||ld(&c->inflight)!=bit||(ld(&c->accepted)&bit))return BG_REJECT;
 __atomic_fetch_or(&c->accepted,bit,__ATOMIC_RELEASE);st(&c->inflight,0);
 if(ld(&c->error)||ld(&c->ingress.error)){lo_abort(&c->ingress.owner);return BG_FAILED;}
 if((ld(&c->ingress.mailbox)&7u)==LO_INACT)lo_close(&c->ingress.owner);
 return BG_OK;
}
int bg_event(struct bg_control*c,uint32_t e,uint32_t tid){if(!c)return LO_INVALID;return lw_event(&c->ingress,e,tid);}
int bg_tick(struct bg_control*c,uint32_t now){
 if(!worker(c))return LO_INVALID;
 if(ld(&c->error)||ld(&c->ingress.error)){lo_abort(&c->ingress.owner);return LO_ERROR;}
 uint32_t target=ld(&c->target_mask);
 if(!target||ld(&c->inflight)||ld(&c->accepted)!=target)return LO_PENDING;
 int r=lw_tick(&c->ingress,now);if(r==LO_ERROR||r==LO_INVALID){bg_fail(c,100);return r;}
 if(ld(&c->ingress.owner.bootstrap_state)==3)st(&c->ready,1);
 /* Cold battery-pull boot may pre-queue LO_INACT before feature start.
  * Publish readiness after proving full INACT drain, single INACT ACK, and
  * verified post-wakeup LO_ACT completion across all registered slots. */
 struct lo_control*o=&c->ingress.owner;struct lo_status*s=&o->status;
 uint32_t request=ld(&o->request),generation=request>>3;
 if(ld(&o->bootstrap_state)==4&&(request&7u)==LO_ACT&&generation&&
    s->worker_generation==generation&&o->worker_event==LO_ACT&&
    ld(&o->proof_generation)==generation&&ld(&o->inact_claim)==generation&&
    ld(&o->act_claim)==generation&&s->barrier_verified_epoch&&
    !ld(&o->error)&&!ld(&c->ingress.error)&&ld(&o->request)==request){
  int slots_ready=1;
  for(unsigned i=0;i<o->cfg.module_count;i++){
   uint32_t ep=s->modules[i].epoch,ph=s->modules[i].phase;
   if(!ep||ep!=ld(&o->module_epoch[i])||(ph!=LP_WAKING&&ph!=LP_ACTIVE))slots_ready=0;
  }
  if(slots_ready)st(&c->ready,1);
 }
 return r;
}
