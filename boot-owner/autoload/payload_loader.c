#include "payload_loader.h"
void pl_init(struct pl_report*r){if(r)*r=(struct pl_report){.abi=1,.bytes=sizeof*r};}
static int full_act(uint32_t r){return(r&7u)==5u&&(r>>3)!=0;}
static int qualified(uint32_t host_pid,uint32_t r){return host_pid>=2&&(r==1||full_act(r));}
static int same_admission(const struct pl_port*p,uint32_t host_pid,uint32_t request){
 uint32_t u=0,v=0,r=0;
 return p->eligible(p->context,&u)&&u==host_pid&&p->activation(p->context,&v,&r)&&v==host_pid&&r==request;
}
int pl_step(struct pl_report*r,const struct pl_port*p){
 if(!r||!p||r->abi!=1||r->bytes!=sizeof*r||!p->eligible||!p->verify_protected_artifact||
    !p->load_verified||!p->resolve_verified_entry||!p->close_owned||
    !p->cancel_verification||!p->activation||!p->resolve_revoked)return -1;
 if(r->close_uncertain||r->replay_forbidden)return 0;
 int pure=r->stage==PL_IDLE||r->stage==PL_SAFE_BUSY||r->stage==PL_PREPARING||r->stage==PL_VERIFYING;
 int known=r->known_payload&&(r->stage==PL_ACTIVATION_PENDING||r->stage==PL_ACTIVATION_EXHAUSTED||
             r->stage==PL_REVOKED||(r->stage==PL_ENTRY_RETURNED&&r->entry_result==0));
 int revoked=r->stage==PL_REVOKED&&r->activation!=0;
 if(!pure&&!known&&!revoked)return 0;
 uint32_t host_pid=0,request=0;
 if(!p->activation(p->context,&host_pid,&request)||!qualified(host_pid,request))return 0;
 int new_act=0;
 if(known||revoked){
  if(request==r->activation){
   if(r->stage!=PL_ACTIVATION_PENDING||r->queue_results>=PL_MAX_ACTIVATION_RESULTS)return 0;
  }else{
   if(!full_act(request)||(request>>3)<=(r->activation>>3))return 0;
   new_act=1;
  }
 }
 if(!r->known_payload&&r->safe_busy_results>=PL_MAX_SAFE_BUSY_RESULTS){r->stage=PL_BUSY_EXHAUSTED;return 0;}
 if(!r->known_payload&&r->preparing_results>=PL_MAX_PREPARING_RESULTS){r->stage=PL_PREPARING_EXHAUSTED;return 0;}
 uint32_t again=0;if(!p->eligible(p->context,&again)||again!=host_pid)return 0;
 if(new_act){r->activation_reentries++;r->queue_activation=request;r->queue_results=0;}
 r->activation=request;r->host_pid=host_pid;r->attempted=1;r->attempts++;
 r->verify_calls++;int verification=p->verify_protected_artifact(p->context);
 if(verification==PL_VERIFY_ABSENT&&!r->known_payload&&!r->verify_more_results){
  r->stage=PL_NO_MANIFEST;r->replay_forbidden=1;return 1;
 }
 if(verification==PL_VERIFY_MORE){
  if(r->known_payload){
   r->verify_cancel_calls++;r->verify_cancel_result=(uint32_t)p->cancel_verification(p->context);
   r->stage=r->verify_cancel_result==1?PL_VERIFY_FAILED:PL_VERIFY_CANCEL_UNKNOWN;r->replay_forbidden=1;return 1;
  }
  r->verify_more_results++;
  if(r->verify_more_results>=PL_MAX_VERIFY_STEPS){
   r->verify_cancel_calls++;r->verify_cancel_result=(uint32_t)p->cancel_verification(p->context);
   r->stage=r->verify_cancel_result==1?PL_VERIFY_EXHAUSTED:PL_VERIFY_CANCEL_UNKNOWN;
   r->replay_forbidden=1;
  }else r->stage=PL_VERIFYING;
  return 1;
 }
 if(verification!=PL_VERIFY_DONE){r->stage=PL_VERIFY_FAILED;r->replay_forbidden=1;return 1;}
 if(!same_admission(p,host_pid,request)){r->stage=PL_REVOKED;r->eligibility_lost=1;return 1;}
 void*h=p->load_verified(p->context);
 if(!h){r->stage=PL_LOAD_FAILED;r->replay_forbidden=1;return 1;}
 pl_entry entry=p->resolve_verified_entry(p->context,h);
 if(!entry){
  if(p->resolve_revoked(p->context)){r->stage=PL_REVOKED;r->eligibility_lost=1;}
  else{r->stage=PL_RESOLVE_FAILED;r->replay_forbidden=1;}
 }
 else if(!same_admission(p,host_pid,request)){r->stage=PL_REVOKED;r->eligibility_lost=1;}
 else{
  int prior_known=r->known_payload;r->entered=1;r->entry_calls++;
  r->entry_result=(uint32_t)entry(h,host_pid);r->stage=PL_ENTRY_RETURNED;
  if(r->entry_result==0){r->known_payload=1;r->accepted_activation=request;}
  else if(r->entry_result==PL_ENTRY_ACTIVATION_PENDING){
   r->known_payload=1;if(r->queue_activation!=request){r->queue_activation=request;r->queue_results=0;}r->queue_results++;
  }else if(r->entry_result==PL_ENTRY_PREPARING&&!prior_known){
   r->preparing_results++;
   if(r->preparing_results==PL_MAX_PREPARING_RESULTS){
    r->cancel_calls++;r->cancel_result=(uint32_t)entry(h,0);
    r->stage=r->cancel_result==PL_ENTRY_CANCELLED?PL_PREPARING_EXHAUSTED:PL_CANCEL_UNKNOWN;
    r->replay_forbidden=1;
   }
  }else if(r->entry_result==PL_ENTRY_SAFE_BUSY&&!prior_known&&!r->preparing_results){r->safe_busy_results++;}
  else r->replay_forbidden=1;
 }
 entry=0;r->closed=1;
 if(p->close_owned(p->context,h)){r->close_uncertain=1;r->replay_forbidden=1;}
 if(r->stage==PL_ENTRY_RETURNED&&!r->close_uncertain&&!r->replay_forbidden){
  if(r->entry_result==PL_ENTRY_ACTIVATION_PENDING)r->stage=r->queue_results<PL_MAX_ACTIVATION_RESULTS?PL_ACTIVATION_PENDING:PL_ACTIVATION_EXHAUSTED;
  else if(r->entry_result==PL_ENTRY_PREPARING)r->stage=PL_PREPARING;
  else if(r->entry_result==PL_ENTRY_SAFE_BUSY)r->stage=r->safe_busy_results<PL_MAX_SAFE_BUSY_RESULTS?PL_SAFE_BUSY:PL_BUSY_EXHAUSTED;
 }
 return 1;
}
