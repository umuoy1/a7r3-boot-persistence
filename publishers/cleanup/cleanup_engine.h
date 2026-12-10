#ifndef A7R_OBSOLETE_CLEANUP_ENGINE_H
#define A7R_OBSOLETE_CLEANUP_ENGINE_H
#include <stdint.h>
#ifndef CL_CUSTOM_SPECS
#define CL_COUNT 2u
#define CL_ALL_MASK ((1u<<CL_COUNT)-1u)
#define CL_BOOT ""
#define CL_PID 0u
#define CL_START 0ull
struct cl_spec {const char*name;uint32_t bytes,mode;const char*sha;};
static const struct cl_spec cl_specs[CL_COUNT]={
{"liba7r_boot_owner.prev-copy.so",72396u,0555u,"1c016fed98d7336df88c790be7f2f3214cdb4717d7fcba12078bea81024d686a"},
{"liba7r_boot_owner.prev-retained.so",72396u,0555u,"1c016fed98d7336df88c790be7f2f3214cdb4717d7fcba12078bea81024d686a"},
};
static const char*const cl_names[CL_COUNT]={
 "liba7r_boot_owner.prev-copy.so",
 "liba7r_boot_owner.prev-retained.so"
};
static const uint64_t cl_expected_inodes[CL_COUNT]={0};
#endif /* CL_CUSTOM_SPECS */
struct cl_identity {uint64_t dev,ino,size;uint32_t mode,uid,gid,nlink;int64_t mtime,ctime;uint32_t mtime_ns,ctime_ns;uint8_t sha[32];};
struct cl_api {
 void*context;
 int(*readonly)(void*);int(*qualify)(void*);int(*root_namespace)(void*);
 int(*remount)(void*,int);
 int(*open_candidate)(void*,unsigned);
 int(*identify)(void*,int,struct cl_identity*);
 int(*namespace_same)(void*,unsigned,int,const struct cl_identity*);
 int(*references)(void*,const struct cl_identity[CL_COUNT],const int[CL_COUNT]);
 int(*unlink_candidate)(void*,unsigned);
 int(*absent)(void*,unsigned);
 int(*sync_dirs)(void*);
 int(*close_candidate)(void*,int);
};
enum {CL_OK=0,CL_INVALID=10,CL_QUALIFY=11,CL_CANDIDATE=12,CL_DISTINCT=13,CL_REFERENCED=14,CL_MOUNT=15,CL_CHANGED=16,CL_UNLINK=17,CL_SYNC=18,CL_CLOSE=19,CL_READONLY=20};
struct cl_result {uint32_t code,verified,deleted,readonly,rw_attempted,close_uncertain;struct cl_identity identity[CL_COUNT];};
int cl_same(const struct cl_identity*,const struct cl_identity*);
int cl_run(const struct cl_api*,int,struct cl_result*);
#endif
