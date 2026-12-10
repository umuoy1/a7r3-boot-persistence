#ifndef A7R_LIVE_PUBLICATION_IDENTITY_H
#define A7R_LIVE_PUBLICATION_IDENTITY_H
#define READY_BUILD_ID 0x3120b001u
#define JOURNAL_DIR_PATH "/tmp/a7r-boot-guard"
#define ACCEPTED_REGISTRY_SHA "38579f6ca90b7b5aa5e524fcb0621fb75204de5981a754b965e593cb6ec9a6e2"
static const unsigned char accepted_installation[16]={0,17,34,51,68,85,102,119,136,153,170,187,204,221,238,255};
struct dep {const char*path;unsigned bytes,uid,gid,mode;const char*hash;};
static const struct dep immutable_dependencies[]={
{"/usr/lib/libIMDB.so",61836,57285,1000,0555,"38579f6ca90b7b5aa5e524fcb0621fb75204de5981a754b965e593cb6ec9a6e2"},
{"/usr/bin/a7r-boot-guard.elf",52756,0,0,0555,"5a09dd4fb56c34439a4c09282c30621fe4633ae47f4c8d76ae7641153a77f37e"},
{"/usr/lib/liba7r_exit_bridge.so",2368,0,0,0555,"3912f68566f0c2dc1ab6e463056923267c1c28fb858d6a04f7d2302bf9b99116"},
};
#define UPDATE_TARGET "liba7r_boot_owner.so"
#define UPDATE_STANDBY "liba7r_boot_owner.prev-copy.so"
#define UPDATE_SOURCE "liba7r_boot_owner.new.so"
#define UPDATE_RETAINED "liba7r_boot_owner.prev-retained.so"
#define UPDATE_OLD_BYTES 72396u
#define UPDATE_NEW_BYTES 72396u
#define UPDATE_OLD_SHA "1c016fed98d7336df88c790be7f2f3214cdb4717d7fcba12078bea81024d686a"
#define UPDATE_NEW_SHA "1c016fed98d7336df88c790be7f2f3214cdb4717d7fcba12078bea81024d686a"
#define UPDATE_MODE 0555u
#endif
