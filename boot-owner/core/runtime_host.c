#include "runtime_host.h"

static struct rh_context *active_host;

static uint32_t ld(const uint32_t *p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static void st(uint32_t *p,uint32_t v){__atomic_store_n(p,v,__ATOMIC_RELEASE);}
static void clear(void *p,unsigned n){uint8_t *b=p;while(n--)*b++=0;}
static void copy(void *d,const void *s,unsigned n){uint8_t *a=d;const uint8_t *b=s;while(n--)*a++=*b++;}
static int eq16(const uint8_t a[16],const uint8_t b[16]){unsigned d=0;for(unsigned i=0;i<16;i++)d|=a[i]^b[i];return !d;}

static struct rh_context *match_host(const uint8_t *id){
 struct rh_context *h=__atomic_load_n(&active_host,__ATOMIC_ACQUIRE);
 if(!h||!id||!ld(&h->s.stage)||!eq16(id,h->instance_id))return 0;
 return h;
}

static int host_pause(const uint8_t *id,uint32_t next_epoch){
 struct rh_context *h=match_host(id);
 if(!h)return LP_STALE;
 int r=lp_pause(&h->control,next_epoch);
 if(r==LP_OK&&ld(&h->hooks_ready)&&h->hooks.on_pause){
  __atomic_fetch_add(&h->s.pause_callbacks,1,__ATOMIC_RELAXED);
  h->hooks.on_pause(h->hooks.context,next_epoch);
 }
 return r;
}

static int host_resume(const uint8_t *id,uint32_t epoch){
 struct rh_context *h=match_host(id);
 if(!h)return LP_STALE;
 return lp_resume(&h->control,epoch);
}

static int host_query(const uint8_t *id,struct lp_status *out){
 struct rh_context *h=match_host(id);
 if(!h||!out)return LP_ERROR;
 clear(out,sizeof *out);
 out->abi=1;
 out->bytes=sizeof *out;
 out->build=LO_MODULE_BUILD;
 lp_report(&h->control,out);
 out->worker_epoch=out->epoch;
 out->wake_epoch=out->epoch;
 int parked=out->phase==LP_PARKED;
 out->pending_work=(!parked&&out->phase==LP_CLOSING)?1u:0u;
 out->pending_registration=0u;
 out->local_drained=parked?1u:0u;
 out->native_quiet=parked?1u:0u;
 out->retained_resources=1u;
 return LP_OK;
}

static const struct a7r_power_api power_api={
 1,sizeof(struct a7r_power_api),LO_MODULE_BUILD,host_pause,host_resume,host_query
};

const struct a7r_power_api *rh_power_api(void){return &power_api;}

int rh_open(struct rh_context *h,uint32_t pid,uint32_t worker_tid,const uint8_t instance_id[16]){
 if(!h||!pid||!worker_tid||pid==worker_tid||!instance_id)return -1;
 unsigned any=0;for(unsigned i=0;i<16;i++)any|=instance_id[i];
 if(!any)return -1;
 clear(h,sizeof *h);
 h->pid=pid;h->worker_tid=worker_tid;
 copy(h->instance_id,instance_id,16);
 adm_init(&h->control.gate);
 /* Construct Slot 0 paused & parked at epoch 1 prior to bg_prepare so an
  * early cold-boot LO_INACT before or during adoption transitions cleanly. */
 if(lp_pause(&h->control,1)!=LP_OK||lp_park(&h->control,1)!=LP_OK)return -1;
 h->s.abi=1;h->s.bytes=sizeof h->s;st(&h->s.stage,1);
 __atomic_store_n(&active_host,h,__ATOMIC_RELEASE);
 return 0;
}

int rh_start(struct rh_context *h,struct bg_control *b){
 if(!h||!b||ld(&h->s.stage)!=1||h->s.error)return -1;
 if(bg_begin(b)!=BG_OK)return -1;
 if(bg_enter(b,BG_SLOT(0))!=BG_OK){h->s.error=2;return -1;}
 h->s.accepted=BG_SLOT(0);
 if(bg_adopt(b,BG_SLOT(0))!=BG_OK){h->s.error=4;return -1;}
 st(&h->s.stage,2);
 return 0;
}

int rh_tick(struct rh_context *h){
 if(!h||ld(&h->s.stage)!=2||h->s.error)return -1;
 uint32_t ph=lp_phase(&h->control),ep=lp_epoch(&h->control);
 if(ph==LP_FAULT){h->s.error=5;return -1;}
 if(ph==LP_CLOSING){
  if(ld(&h->hooks_ready)&&h->hooks.is_quiescent){
   __atomic_fetch_add(&h->s.quiescent_polls,1,__ATOMIC_RELAXED);
   int q=h->hooks.is_quiescent(h->hooks.context,ep);
   if(q<0){lp_fault(&h->control,10);h->s.error=10;return -1;}
   if(q==0){h->s.payload_quiescent=0;return 1;}
  }
  h->s.payload_quiescent=1;
  int pr=lp_park(&h->control,ep);
  if(pr==LP_ERROR){h->s.error=11;return -1;}
  return pr==LP_OK?0:1;
 }
 if(ph==LP_WAKING){
  int or_rc=lp_open(&h->control,ep);
  if(or_rc==LP_ERROR){h->s.error=12;return -1;}
  if(or_rc==LP_OK&&lp_phase(&h->control)==LP_ACTIVE){
   if(h->s.last_resumed_epoch!=ep){
    h->s.last_resumed_epoch=ep;
    if(ld(&h->hooks_ready)&&h->hooks.on_resume){
     __atomic_fetch_add(&h->s.resume_callbacks,1,__ATOMIC_RELAXED);
     h->hooks.on_resume(h->hooks.context,ep);
    }
   }
   return 0;
  }
  return 1;
 }
 return 0;
}

int rh_register_hooks(struct rh_context *h,void *pinned_handle,const struct a7r_payload_hooks *hooks){
 if(!h||ld(&h->s.stage)!=2||h->s.error||!pinned_handle||!hooks)return -1;
 if(hooks->abi!=A7R_PAYLOAD_HOOKS_ABI||hooks->bytes!=sizeof(struct a7r_payload_hooks))return -1;
 uint32_t zero=0;
 if(!__atomic_compare_exchange_n(&h->hooks_claimed,&zero,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return -1;
 h->pinned_handle=pinned_handle;
 h->hooks=*hooks;
 st(&h->s.hooks_registered,1);
 st(&h->hooks_ready,1);
 return 0;
}

int rh_finish(struct rh_context *h,const struct lo_status *proof){
 if(!h||!proof||h->s.finish_error)return -1;
 if(h->s.finish_stage==2)return 0;
 if(!h->s.finish_stage){
  if(h->s.accepted!=BG_SLOT(0)||proof->abi!=1||proof->bytes!=sizeof *proof||
     proof->build!=LO_BUILD||proof->event!=LO_EXIT||proof->error||!proof->exit_drained||
     !proof->generation||proof->proof_generation!=proof->generation||
     proof->modules[0].phase!=LP_PARKED||!proof->modules[0].local_drained||
     proof->barrier.stage!=8||proof->barrier.error||!proof->barrier.barrier_ok||
     !proof->barrier.notify_unchanged||proof->barrier.retained_ids||proof->barrier.held_message){
   h->s.finish_error=1;return -1;
  }
  h->s.finish_stage=1;
 }
 if(h->s.finish_stage==1){
  if(ld(&h->hooks_ready)&&h->hooks.on_exit&&!h->s.payload_exited){
   __atomic_fetch_add(&h->s.exit_polls,1,__ATOMIC_RELAXED);
   int rc=h->hooks.on_exit(h->hooks.context);
   if(rc>0)return 1;
   if(rc<0){h->s.finish_error=2;return -1;}
  }
  h->s.payload_exited=1;
  h->s.finish_stage=2;
  return 0;
 }
 return 1;
}

void rh_snapshot_status(const struct rh_context *h,struct rh_status *out){
 if(!h||!out)return;
 out->abi=h->s.abi;
 out->bytes=h->s.bytes;
 out->stage=ld(&h->s.stage);
 out->error=h->s.error;
 out->accepted=h->s.accepted;
 out->hooks_registered=ld(&h->s.hooks_registered);
 out->pause_callbacks=__atomic_load_n(&h->s.pause_callbacks,__ATOMIC_RELAXED);
 out->resume_callbacks=__atomic_load_n(&h->s.resume_callbacks,__ATOMIC_RELAXED);
 out->quiescent_polls=__atomic_load_n(&h->s.quiescent_polls,__ATOMIC_RELAXED);
 out->exit_polls=__atomic_load_n(&h->s.exit_polls,__ATOMIC_RELAXED);
 out->last_resumed_epoch=h->s.last_resumed_epoch;
 out->payload_quiescent=h->s.payload_quiescent;
 out->payload_exited=h->s.payload_exited;
 out->finish_stage=h->s.finish_stage;
 out->finish_error=h->s.finish_error;
}
