#include "owner.h"
static uint32_t ld(const uint32_t*p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static void st(uint32_t*p,uint32_t v){__atomic_store_n(p,v,__ATOMIC_RELEASE);}
static void clear(void*p,unsigned n){uint8_t*b=p;while(n--)*b++=0;}
static void copy(void*d,const void*s,unsigned n){uint8_t*a=d;const uint8_t*b=s;while(n--)*a++=*b++;}
static int eq16(const uint8_t a[16],const uint8_t b[16]){unsigned d=0;for(unsigned i=0;i<16;i++)d|=a[i]^b[i];return !d;}
static int live(const struct lo_control*c){return c&&ld(&c->initialized);}
static int own(const struct lo_control*c,uint32_t id){return live(c)&&c->cfg.port.tid(c->cfg.port.context)==id;}
static int fail(struct lo_control*c,uint32_t why){
 uint32_t zero=0;if(__atomic_compare_exchange_n(&c->error,&zero,why,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)){
  for(unsigned i=0;i<c->cfg.module_count;i++){
   uint32_t ep=ld(&c->module_epoch[i]);
   if(ep<UINT32_MAX)st(&c->pause_result[i],c->cfg.modules[i].api->pause(c->cfg.modules[i].id,ep+1));
  }
 }
 return LO_ERROR;
}
static void max_epoch(uint32_t*p,uint32_t value){uint32_t old=ld(p);while(value>old&&!__atomic_compare_exchange_n(p,&old,value,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE));}
static int same(const struct lo_control*c,uint32_t g,uint32_t e){return ld(&c->request)==((g<<3)|e);}
static void revoke(struct lo_control*c){
 for(unsigned i=0;i<c->cfg.module_count;i++){
  if(ld(&c->module_epoch[i])==UINT32_MAX){fail(c,1);return;}
 }
 for(unsigned i=0;i<c->cfg.module_count;i++){
  uint32_t ep=ld(&c->module_epoch[i]);
  st(&c->pause_result[i],c->cfg.modules[i].api->pause(c->cfg.modules[i].id,ep+1));
 }
}
int lo_init(struct lo_control*c,const struct lo_config*q){
 if(!c||ld(&c->initialized)||!q||!q->port.tid||!q->port.native_state||!q->port.completion||!q->port.barrier||!q->pid||!q->im_tid||!q->worker_tid||q->im_tid==q->worker_tid||!q->descriptor)return LO_INVALID;
 if(q->port.tid(q->port.context)!=q->worker_tid||!q->module_count||q->module_count>LO_MAX_MODULES)return LO_INVALID;
 for(unsigned i=0;i<q->module_count;i++){
  const struct a7r_power_api*api=q->modules[i].api;
  if(!api||api->abi!=1||api->bytes!=sizeof*api||api->build!=LO_MODULE_BUILD||!api->pause||!api->resume||!api->query)return LO_INVALID;
  unsigned any=0;for(unsigned k=0;k<16;k++)any|=q->modules[i].id[k];
  if(!any)return LO_INVALID;
  for(unsigned j=0;j<i;j++)if(eq16(q->modules[i].id,q->modules[j].id))return LO_INVALID;
 }
 clear(c,sizeof*c);copy(&c->cfg,q,sizeof*q);
 c->status.abi=1;c->status.bytes=sizeof c->status;c->status.build=LO_BUILD;c->status.module_count=q->module_count;
 st(&c->initialized,1);return LO_OK;
}
int lo_bootstrap_arm(struct lo_control*c){
 if(!c||!own(c,c->cfg.worker_tid)||ld(&c->handoff_sealed)||ld(&c->request)||ld(&c->error)||ld(&c->bootstrap_state))return LO_INVALID;
 for(unsigned i=0;i<c->cfg.module_count;i++)st(&c->module_epoch[i],1);
 st(&c->bootstrap_state,1);return LO_OK;
}
int lo_adopt(struct lo_control*c,uint32_t request){
 if(!c||!own(c,c->cfg.worker_tid)||ld(&c->handoff_sealed)||ld(&c->error))return LO_INVALID;
 uint32_t e=request&7u,g=request>>3,old=ld(&c->request),oe=old&7u,og=old>>3;
 if(!((e==LO_INIT&&!g)||(e==LO_ACT&&g==1)||(e==LO_INACT&&g)))return LO_INVALID;
 if(g<og||(oe==LO_INACT&&e!=LO_INACT)||(oe==LO_ACT&&e==LO_INIT))return LO_INVALID;
 st(&c->request,request);if(e==LO_INACT)revoke(c);return ld(&c->error)?LO_ERROR:LO_OK;
}
int lo_close(struct lo_control*c){if(!live(c))return LO_INVALID;revoke(c);return ld(&c->error)?LO_ERROR:LO_OK;}
int lo_abort(struct lo_control*c){if(!live(c))return LO_INVALID;fail(c,61);revoke(c);return LO_ERROR;}
int lo_event(struct lo_control*c,uint32_t e){
 if(!c||!own(c,c->cfg.im_tid)||e<LO_INIT||e>LO_EXIT)return LO_INVALID;
 st(&c->handoff_sealed,1);
 if(ld(&c->error)){if(e==LO_INACT||e==LO_EXIT)revoke(c);return LO_ERROR;}
 uint32_t request=ld(&c->request),old=request&7u,g=request>>3;
 if(e==LO_INIT){if(old)return LO_ALREADY;st(&c->request,(g<<3)|e);return LO_OK;}
 if(!old)return LO_INVALID;
 if(e==LO_ACT&&old==LO_ACT)return LO_ALREADY;
 if(e==LO_ACT&&old==LO_INIT&&!g){st(&c->request,(1u<<3)|e);return LO_PENDING;}
 if(e==LO_INACT||e==LO_EXIT){
  if(g==(UINT32_MAX>>3)){revoke(c);return fail(c,2);}
  if(e==LO_INACT&&((old==LO_INACT&&ld(&c->inact_claim)==g)||(old==LO_ACT&&ld(&c->act_claim)!=g))){revoke(c);return fail(c,3);}
  st(&c->request,((g+1)<<3)|e);revoke(c);return ld(&c->error)?LO_ERROR:LO_PENDING;
 }
 if(!g||ld(&c->proof_generation)!=g||ld(&c->inact_claim)!=g)return fail(c,4);
 if(e==LO_SUS){if(old!=LO_INACT)return fail(c,5);st(&c->request,(g<<3)|e);return LO_OK;}
 if(e==LO_RES){if(old!=LO_SUS)return fail(c,6);st(&c->request,(g<<3)|e);return LO_OK;}
 if(e==LO_ACT){
  if(old!=LO_RES&&old!=LO_INACT)return fail(c,7);
  st(&c->request,(g<<3)|e);
  for(unsigned i=0;i<c->cfg.module_count;i++){
   if(!ld(&c->error))st(&c->resume_result[i],c->cfg.modules[i].api->resume(c->cfg.modules[i].id,ld(&c->module_epoch[i])));
  }
  if(ld(&c->error)){revoke(c);return LO_ERROR;}
  return LO_PENDING;
 }
 return LO_INVALID;
}
static int sample_all(struct lo_control*c){
 for(unsigned i=0;i<c->cfg.module_count;i++){
  struct lp_status*p=&c->status.modules[i];
  int rc=c->cfg.modules[i].api->query(c->cfg.modules[i].id,p);
  if(rc==LP_BUSY)return LO_PENDING;
  if(rc||p->abi!=1||p->bytes!=sizeof*p||p->build!=LO_MODULE_BUILD||p->reserved>2||p->error||p->phase==LP_FAULT)return fail(c,10+2*i);
  if(p->epoch<ld(&c->module_epoch[i]))return fail(c,11+2*i);
  max_epoch(&c->module_epoch[i],p->epoch);
 }
 return LO_OK;
}
static int module_parked(const struct lp_status*p){
 return p->phase==LP_PARKED&&p->epoch&&p->worker_epoch==p->epoch&&p->local_drained&&p->native_quiet&&(p->word&3u)==1u&&!p->pending_work&&!p->pending_registration&&p->retained_resources;
}
static int send_once(struct lo_control*c,uint32_t g,uint32_t e){
 uint32_t*claim=e==LO_INACT?&c->inact_claim:&c->act_claim,cmd=e==LO_INACT?0x940122u:0x940123u;
 if(ld(claim)==g)return LO_ALREADY;
 struct lo_im_state im={0};int rc=c->cfg.port.native_state(c->cfg.port.context,cmd,&im);if(rc==1)return LO_PENDING;
 if(rc||im.pid!=c->cfg.pid||im.descriptor!=c->cfg.descriptor||im.module_id!=0xfffe||im.type!=0x20000003)return fail(c,20);
 if(im.state!=(e==LO_INACT?3u:5u)||!im.pending)return LO_PENDING;
 if(ld(&c->error))return LO_ERROR;if(!same(c,g,e))return LO_PENDING;
 st(claim,g);if(e==LO_INACT)c->status.inact_sends++;else c->status.act_sends++;
 if(c->cfg.port.completion(c->cfg.port.context,cmd,0xfffe))return fail(c,21);
 return LO_OK;
}
static int initial_request(const struct lo_control*c){uint32_t r=ld(&c->request);return !ld(&c->error)&&(r==LO_INIT||r==((1u<<3)|LO_ACT));}
static int grant_initial(struct lo_control*c,unsigned index){
 if(!initial_request(c))return LO_PENDING;
 uint32_t result=(uint32_t)c->cfg.modules[index].api->resume(c->cfg.modules[index].id,1);
 c->status.bootstrap_result[index]=result;
 if(!initial_request(c)){revoke(c);return ld(&c->error)?LO_ERROR:LO_PENDING;}
 if(result!=LP_OK&&result!=LP_ALREADY&&result!=LP_BUSY)return fail(c,42);
 return LO_OK;
}
static int bootstrap_tick(struct lo_control*c,uint32_t now){
 uint32_t b=ld(&c->bootstrap_state);if(!b||b==4)return LO_OK;
 if(!initial_request(c)){st(&c->bootstrap_state,4);return LO_OK;}
 struct lo_status*s=&c->status;
 if(b!=3&&(uint32_t)(now-s->started_ms)>=10000)return fail(c,40);
 int r=sample_all(c);if(r)return r;
 if(!initial_request(c))return LO_PENDING;
 for(unsigned i=0;i<c->cfg.module_count;i++)if(s->modules[i].epoch!=1)return fail(c,41);
 if(b==1){
  for(unsigned i=0;i<c->cfg.module_count;i++)if(!module_parked(&s->modules[i]))return LO_PENDING;
  if(!s->bootstrap_barrier){
   s->bootstrap_barrier=1;
   if(c->cfg.port.barrier(c->cfg.port.context,&s->barrier)||s->barrier.abi!=1||s->barrier.bytes!=sizeof s->barrier||s->barrier.stage!=8||s->barrier.error||!s->barrier.barrier_ok||!s->barrier.notify_unchanged||s->barrier.retained_ids||s->barrier.held_message)return fail(c,43);
   return LO_PENDING;
  }
  s->bootstrap_barrier=2;st(&c->bootstrap_state,2);b=2;
 }
 if(b==2){
  for(unsigned i=0;i<c->cfg.module_count;i++){
   uint32_t ph=s->modules[i].phase;
   if(ph==LP_PARKED||ph==LP_WAKING){r=grant_initial(c,i);if(r)return r;}
  }
  for(unsigned i=0;i<c->cfg.module_count;i++){
   uint32_t ph=s->modules[i].phase;
   if(ph!=LP_WAKING&&ph!=LP_ACTIVE)return LO_PENDING;
  }
  st(&c->bootstrap_state,3);
 }else{
  for(unsigned i=0;i<c->cfg.module_count;i++){
   if(s->modules[i].phase==LP_WAKING){r=grant_initial(c,i);if(r)return r;}
  }
 }
 return LO_OK;
}
int lo_tick(struct lo_control*c,uint32_t now){
 if(!c||!own(c,c->cfg.worker_tid))return LO_INVALID;st(&c->handoff_sealed,1);if(ld(&c->error))return LO_ERROR;
 uint32_t request=ld(&c->request),e=request&7u,g=request>>3;struct lo_status*s=&c->status;
 if(!e)return LO_INVALID;
 if(s->worker_generation!=g||c->worker_event!=e){s->worker_generation=g;c->worker_event=e;s->started_ms=now;}
 int bootstrap_result=bootstrap_tick(c,now);if(bootstrap_result!=LO_OK)return bootstrap_result;
 if(e==LO_INIT||e==LO_SUS||e==LO_RES)return LO_OK;
 if(e==LO_ACT){
  int sent=send_once(c,g,e);if(sent!=LO_ALREADY)return sent;
  int r=sample_all(c);if(r)return r;if(!same(c,g,e))return LO_PENDING;
  int all_active=1;
  for(unsigned i=0;i<c->cfg.module_count;i++){
   if(s->modules[i].phase==LP_WAKING)c->cfg.modules[i].api->resume(c->cfg.modules[i].id,s->modules[i].epoch);
   if(s->modules[i].phase!=LP_ACTIVE)all_active=0;
  }
  return all_active?LO_OK:LO_PENDING;
 }
 if(e!=LO_INACT&&e!=LO_EXIT)return LO_INVALID;
 if(e==LO_INACT&&ld(&c->inact_claim)==g)return LO_ALREADY;
 if(e==LO_EXIT&&s->exit_drained)return LO_OK;
 if((uint32_t)(now-s->started_ms)>=10000)return fail(c,30);
 int rc=sample_all(c);if(rc)return rc;if(!same(c,g,e))return LO_PENDING;
 for(unsigned i=0;i<c->cfg.module_count;i++){
  struct lp_status*p=&s->modules[i];
  if(p->phase==LP_ACTIVE||p->phase==LP_WAKING){
   if(p->epoch==UINT32_MAX)return fail(c,31);
   st(&c->pause_result[i],c->cfg.modules[i].api->pause(c->cfg.modules[i].id,p->epoch+1));
   return LO_PENDING;
  }
 }
 uint32_t parked_epoch=0;
 for(unsigned i=0;i<c->cfg.module_count;i++){
  if(!module_parked(&s->modules[i]))return LO_PENDING;
  if(s->modules[i].epoch>parked_epoch)parked_epoch=s->modules[i].epoch;
 }
 if(s->barrier_verified_epoch!=parked_epoch){
  if(c->barrier_pending_epoch==parked_epoch){s->barrier_verified_epoch=parked_epoch;c->barrier_pending_epoch=0;}
  else{
   if(s->barrier_attempt_epoch==parked_epoch)return fail(c,32);s->barrier_attempt_epoch=parked_epoch;
   if(c->cfg.port.barrier(c->cfg.port.context,&s->barrier)||s->barrier.abi!=1||s->barrier.bytes!=sizeof s->barrier||s->barrier.stage!=8||s->barrier.error||!s->barrier.barrier_ok||!s->barrier.notify_unchanged||s->barrier.retained_ids||s->barrier.held_message)return fail(c,33);
   c->barrier_pending_epoch=parked_epoch;return LO_PENDING;
  }
 }
 if(!same(c,g,e))return LO_PENDING;st(&c->proof_generation,g);
 if(e==LO_EXIT){s->exit_drained=1;return LO_OK;}
 return send_once(c,g,e);
}
int lo_report(const struct lo_control*c,struct lo_status*out){
 if(!c||!out||!own(c,c->cfg.worker_tid))return LO_INVALID;copy(out,&c->status,sizeof*out);
 uint32_t request=ld(&c->request);
 out->bootstrap_state=ld(&c->bootstrap_state);out->event=request&7u;out->generation=request>>3;
 out->error=ld(&c->error);out->proof_generation=ld(&c->proof_generation);
 out->inact_claim=ld(&c->inact_claim);out->act_claim=ld(&c->act_claim);
 for(unsigned i=0;i<c->cfg.module_count;i++){
  out->module_epoch[i]=ld(&c->module_epoch[i]);
  out->pause_result[i]=ld(&c->pause_result[i]);
  out->resume_result[i]=ld(&c->resume_result[i]);
 }
 return LO_OK;
}
