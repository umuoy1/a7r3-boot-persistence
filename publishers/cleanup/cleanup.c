/* Zero-reference retired-inode flash space reclaimer for /usr/lib.
 * Scans /proc/<pid>/maps and /proc/<pid>/fd across all live processes to prove
 * that retired hardlink aliases are completely unreferenced before unlinkat(). */
#define _GNU_SOURCE
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <dirent.h>
#include <inttypes.h>
#include "../commit/install.c"
#include "cleanup_identity.h"
#include "cleanup_engine.h"

static int usr=-1,lib=-1,journal=-1;
static unsigned qualification_stage;
struct epoch {char boot[40];uint32_t pid;uint64_t start;};
static int qualify(const struct epoch*);
static int hex32(const char*s,unsigned char out[32]){if(strlen(s)!=64)return 0;for(unsigned i=0;i<32;i++){unsigned v;if(sscanf(s+2*i,"%2x",&v)!=1)return 0;out[i]=(unsigned char)v;}return 1;}
static int bounded(const char*p,char*b,unsigned cap){int f=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(f<0)return -1;unsigned n=0,calls=0;int good=1;while(n+1<cap&&calls++<1024){ssize_t r=read(f,b+n,cap-n-1);if(r<0&&errno==EINTR)continue;if(r<0){good=0;break;}if(!r)break;n+=(unsigned)r;}char tail;if(read(f,&tail,1))good=0;if(close(f))good=0;b[n]=0;return good?(int)n:-1;}
static int ro(void*x){(void)x;struct stat s;struct statfs f;if(usr<0||fstat(usr,&s)||!S_ISDIR(s.st_mode)||s.st_uid||major(s.st_dev)!=252||minor(s.st_dev)!=15||fstatfs(usr,&f)||f.f_type!=0xef53)return -1;return !!(f.f_flags&MS_RDONLY);}
static int remount(void*x,int readonly){
 if(ro(0)<0||(!readonly&&!qualify(x)))return -1;
 return mount(0,"/usr",0,MS_REMOUNT|MS_RELATIME|(readonly?MS_RDONLY:0),0);
}
static int dependency(const char*path,unsigned bytes,unsigned uid,unsigned gid,unsigned mode,const char*hash){int f=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);struct identity i;unsigned char want[32];int good=f>=0&&!identify(f,&i)&&i.s.st_size>0&&(!bytes||(i.s.st_size==(off_t)bytes&&hex32(hash,want)&&!memcmp(i.hash,want,32)))&&i.s.st_uid==uid&&i.s.st_gid==gid&&i.s.st_mode==(S_IFREG|mode)&&i.s.st_nlink==1&&major(i.s.st_dev)==252&&minor(i.s.st_dev)==15;if(f>=0&&close(f))good=0;return good;}
static int image_identity(const char*path){
 int f=open(path,O_RDONLY|O_CLOEXEC);if(f<0)return 0;struct stat a={0},b={0};unsigned char want[32]={0},digest[32],block[4096];struct sha256 h;sha_init(&h);int good=!fstat(f,&a)&&S_ISREG(a.st_mode)&&a.st_size>0&&a.st_size<64*1024*1024&&hex32("866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225",want);off_t left=good?a.st_size:0;unsigned calls=0;
 while(good&&left&&calls++<32768){ssize_t n=read(f,block,left>4096?4096:(size_t)left);if(n<0&&errno==EINTR)continue;if(n<=0){good=0;break;}sha_add(&h,block,n);left-=n;}char more;if(left||read(f,&more,1)!=0||fstat(f,&b)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_size!=b.st_size||a.st_mode!=b.st_mode||a.st_uid!=b.st_uid||a.st_gid!=b.st_gid)good=0;sha_end(&h,digest);if(memcmp(digest,want,32))good=0;if(close(f))good=0;return good;
}
static int proc_epoch(const struct epoch*e){char p[80],b[2048];if(bounded("/proc/sys/kernel/random/boot_id",b,sizeof b)!=37||memcmp(b,e->boot,36)||b[36]!='\n')return 0;snprintf(p,sizeof p,"/proc/%u/stat",e->pid);if(bounded(p,b,sizeof b)<0)return 0;unsigned id=0;if(sscanf(b,"%u",&id)!=1||id!=e->pid)return 0;char*q=strrchr(b,')');if(!q||q[1]!=' ')return 0;q+=2;uint64_t parent=0,start=0;for(unsigned field=3;*q&&field<=22;field++){char*n=strchr(q,' ');if(field==4)parent=strtoull(q,0,10);if(field==22)start=strtoull(q,0,10);if(!n)break;q=n+1;}if(parent!=1||start!=e->start)return 0;snprintf(p,sizeof p,"/proc/%u/exe",e->pid);ssize_t n=readlink(p,b,sizeof b);return n==15&&!memcmp(b,"/usr/bin/im.elf",15)&&image_identity(p);}
static int qualified_ready(const struct epoch*e){struct gx_config c={.ready_build=READY_BUILD_ID};memcpy(c.nonce,accepted_installation,16);memcpy(c.boot,e->boot,40);if(!hex32(ACCEPTED_REGISTRY_SHA,c.candidate))return 0;struct gx_record r,a,b;int av=read_record(journal,"state.a",&a),bv=read_record(journal,"state.b",&b);if(av!=1||bv!=1||!gx_valid(&a,&c)||!gx_valid(&b,&c)||(a.seq>b.seq?a.seq-b.seq:b.seq-a.seq)!=1)return 0;struct gx_record*s=a.seq>b.seq?&a:&b,*previous=a.seq>b.seq?&b:&a;if(s->pid<2||s->pid!=previous->pid||s->phase!=GX_ACCEPTED||s->code||previous->phase!=GX_STARTED||previous->code||memcmp(a.boot,e->boot,40)||memcmp(b.boot,e->boot,40)||read_record(journal,"ready.bin",&r)!=1||!gx_valid(&r,&c)||r.phase!=GX_READY||r.seq!=1||r.code!=c.ready_build||memcmp(r.boot,e->boot,40)||r.pid!=e->pid||memcmp(r.extra,&e->start,8))return 0;return 1;}
static int qualify(const struct epoch*e){struct stat s;qualification_stage=1;
 if(!e||geteuid()||fstat(lib,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=57285||s.st_gid!=1000||(s.st_mode&07777)!=0755||major(s.st_dev)!=252||minor(s.st_dev)!=15||fstat(journal,&s)||!S_ISDIR(s.st_mode)||s.st_uid||s.st_gid||(s.st_mode&07777)!=0700)return 0;
 qualification_stage=2;if(!proc_epoch(e))return 0;
 qualification_stage=3;if(!qualified_ready(e))return 0;
 for(unsigned i=0;i<sizeof immutable_dependencies/sizeof immutable_dependencies[0];i++){qualification_stage=100+i;const struct dep*d=&immutable_dependencies[i];if(!dependency(d->path,d->bytes,d->uid,d->gid,d->mode,d->hash))return 0;}
 qualification_stage=4;if(!proc_epoch(e)||!qualified_ready(e))return 0;
 qualification_stage=0;return 1;
}
static int uuid(const char*s){if(strlen(s)!=36)return 0;for(unsigned i=0;i<36;i++){char c=s[i];if(i==8||i==13||i==18||i==23){if(c!='-')return 0;}else if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;}return 1;}

static struct stat pinned_usr,pinned_lib;
static unsigned scan_pids,scan_lines,scan_fds,scan_bytes,reference_pid,reference_kind;
static int decimal_name(const char*s){if(!*s)return 0;for(unsigned i=0;s[i];i++)if(s[i]<'0'||s[i]>'9'||i>=10)return 0;return 1;}
static int referenced(const struct cl_identity ids[CL_COUNT],dev_t dev,ino_t ino){for(unsigned i=0;i<CL_COUNT;i++)if(ids[i].dev==(uint64_t)dev&&ids[i].ino==(uint64_t)ino)return 1;return 0;}
static int parse_map(const char*line,const struct cl_identity ids[CL_COUNT]){
 unsigned long long lo,hi,off,ino;unsigned ma,mi;char perm[8];int used=0;
 if(sscanf(line,"%llx-%llx %7s %llx %x:%x %llu %n",&lo,&hi,perm,&off,&ma,&mi,&ino,&used)!=7||!used||lo>=hi||ma>0xfff||mi>0xfffff)return -1;
 return referenced(ids,makedev(ma,mi),(ino_t)ino);
}
static int is_held(int f,const int held[CL_COUNT]){for(unsigned i=0;i<CL_COUNT;i++)if(f==held[i])return 1;return 0;}
static int scan_references(void*x,const struct cl_identity ids[CL_COUNT],const int held[CL_COUNT]){
 (void)x;scan_pids=scan_lines=scan_fds=scan_bytes=reference_pid=reference_kind=0;DIR*proc=opendir("/proc");if(!proc)return -1;int result=0;struct dirent*de;errno=0;
 while((errno=0,(de=readdir(proc)))){if(!decimal_name(de->d_name))continue;if(++scan_pids>4096){result=-1;break;}unsigned pid=(unsigned)strtoul(de->d_name,0,10);int pd=openat(dirfd(proc),de->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(pd<0){if(errno==ENOENT||errno==ESRCH)continue;result=-1;break;}
  int mf=openat(pd,"maps",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(mf<0){int gone=errno==ENOENT||errno==ESRCH;close(pd);if(gone)continue;result=-1;break;}FILE*m=fdopen(mf,"r");if(!m){close(mf);close(pd);result=-1;break;}char line[2048];unsigned lines=0;
  while(fgets(line,sizeof line,m)){size_t n=strlen(line);if(!n||line[n-1]!='\n'||++lines>8192||++scan_lines>131072||(scan_bytes+=(unsigned)n)>32u*1024*1024){result=-1;break;}int hit=parse_map(line,ids);if(hit){result=hit<0?-1:1;reference_pid=pid;reference_kind=1;break;}}
  int map_error=ferror(m);if(fclose(m))map_error=1;if(map_error)result=-1;if(result){close(pd);break;}
  int ff=openat(pd,"fd",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(ff<0){int gone=errno==ENOENT||errno==ESRCH;close(pd);if(gone)continue;result=-1;break;}DIR*fds=fdopendir(ff);if(!fds){close(ff);close(pd);result=-1;break;}struct dirent*fe;unsigned count=0;
  while((errno=0,(fe=readdir(fds)))){if(!decimal_name(fe->d_name))continue;if(++count>8192||++scan_fds>131072){result=-1;break;}struct stat st;if(fstatat(dirfd(fds),fe->d_name,&st,0)){if(errno==ENOENT||errno==ESRCH)continue;result=-1;break;}if(!referenced(ids,st.st_dev,st.st_ino))continue;int f=(int)strtoul(fe->d_name,0,10);if(pid==(unsigned)getpid()&&is_held(f,held))continue;result=1;reference_pid=pid;reference_kind=2;break;}
  if(!fe&&errno)result=-1;if(closedir(fds))result=-1;if(close(pd))result=-1;if(result)break;errno=0;
 }
 if(!de&&errno)result=-1;if(closedir(proc))result=-1;return result;
}
static int stat_same(const struct stat*a,const struct stat*b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;}
static int ci(void*x,int fd,struct cl_identity*out){(void)x;struct identity a;struct stat b;if(identify(fd,&a)||fstat(fd,&b)||!stat_same(&a.s,&b))return -1;*out=(struct cl_identity){.dev=a.s.st_dev,.ino=a.s.st_ino,.size=a.s.st_size,.mode=a.s.st_mode,.uid=a.s.st_uid,.gid=a.s.st_gid,.nlink=a.s.st_nlink,.mtime=a.s.st_mtim.tv_sec,.ctime=a.s.st_ctim.tv_sec,.mtime_ns=a.s.st_mtim.tv_nsec,.ctime_ns=a.s.st_ctim.tv_nsec};memcpy(out->sha,a.hash,32);return 0;}
static int cq(void*x){return qualify(x);}
static int root_namespace(void*x){(void)x;int u=open("/usr",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),l=open("/usr/lib",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat a,b;int good=u>=0&&l>=0&&!fstat(u,&a)&&!fstat(l,&b)&&a.st_dev==pinned_usr.st_dev&&a.st_ino==pinned_usr.st_ino&&b.st_dev==pinned_lib.st_dev&&b.st_ino==pinned_lib.st_ino;if(u>=0&&close(u))good=0;if(l>=0&&close(l))good=0;return good;}
static int co(void*x,unsigned i){(void)x;return i<CL_COUNT?openat(lib,cl_names[i],O_RDONLY|O_NOFOLLOW|O_CLOEXEC):-1;}
static int cn(void*x,unsigned i,int held,const struct cl_identity*expected){if(i>=CL_COUNT||!expected||(cl_expected_inodes[i]&&expected->ino!=cl_expected_inodes[i]))return 0;struct cl_identity a,b;int good=i<CL_COUNT&&!ci(x,held,&a)&&cl_same(&a,expected),f=co(x,i);if(f<0)return 0;if(ci(x,f,&b)||!cl_same(&b,expected))good=0;if(close(f))good=0;return good;}
static int cm(void*x,int readonly){int rc=remount(x,readonly);if(readonly&&rc)rc=mount(0,"/usr",0,MS_REMOUNT|MS_RELATIME|MS_RDONLY,0);return rc;}
static int cu(void*x,unsigned i){(void)x;return i<CL_COUNT?unlinkat(lib,cl_names[i],0):-1;}
static int ca(void*x,unsigned i){(void)x;struct stat s;if(i>=CL_COUNT||!fstatat(lib,cl_names[i],&s,AT_SYMLINK_NOFOLLOW))return 0;return errno==ENOENT;}
static int cs(void*x){(void)x;int a=fsync(lib),b=fsync(usr);return a||b?-1:0;}
static int cc(void*x,int fd){(void)x;return close(fd);}
static void space(const char*when){struct statfs f;if(usr<0||fstatfs(usr,&f)){printf("RETIRED_CLEAN_SPACE when=%s unknown=1\n",when);return;}printf("RETIRED_CLEAN_SPACE when=%s bsize=%lu bfree=%lu bavail=%lu free_bytes=%"PRIu64"\n",when,(unsigned long)f.f_bsize,(unsigned long)f.f_bfree,(unsigned long)f.f_bavail,(uint64_t)f.f_bsize*f.f_bfree);}
int main(int argc,char**argv){
 setbuf(stdout,0);
 if(argc!=5||(!strcmp(argv[1],"--verify")?0:strcmp(argv[1],"--commit"))||!uuid(argv[2]))return 90;
 struct epoch e={0};memcpy(e.boot,argv[2],36);char*end=0;errno=0;
 unsigned long p=strtoul(argv[3],&end,10);if(errno||!end||*end||p<2||p>INT_MAX)return 91;
 e.pid=(uint32_t)p;errno=0;e.start=strtoull(argv[4],&end,10);if(errno||!end||*end||!e.start||argv[4][0]=='-')return 91;
 if((CL_BOOT[0]&&strcmp(e.boot,CL_BOOT))||(CL_PID&&e.pid!=CL_PID)||(CL_START&&e.start!=CL_START))return 93;
 usr=open("/usr",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 lib=open("/usr/lib",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 journal=open(JOURNAL_DIR_PATH,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 space("before");
 struct cl_result r={.code=92};int commit=!strcmp(argv[1],"--commit");
 if(usr>=0&&lib>=0&&journal>=0&&!fstat(usr,&pinned_usr)&&!fstat(lib,&pinned_lib)){
  struct cl_api a={&e,ro,cq,root_namespace,cm,co,ci,cn,scan_references,cu,ca,cs,cc};
  cl_run(&a,commit,&r);
 }
 space("after");
 for(unsigned i=0;i<CL_COUNT;i++){
  printf("RETIRED_CLEAN_FILE name=%s dev=%"PRIu64" ino=%"PRIu64" bytes=%"PRIu64" nlink=%u expected_sha=%s\n",
         cl_names[i],r.identity[i].dev,r.identity[i].ino,r.identity[i].size,r.identity[i].nlink,cl_specs[i].sha);
 }
 if(journal>=0&&close(journal)&&!r.code)r.code=CL_CLOSE;
 if(lib>=0&&close(lib)&&!r.code)r.code=CL_CLOSE;
 if(usr>=0&&close(usr)&&!r.code)r.code=CL_CLOSE;
 printf("RETIRED_CLEAN mode=%s code=%u verified=%u deleted_mask=%u readonly=%u rw_attempted=%u close_uncertain=%u qualification=%u pids=%u maplines=%u fdchecks=%u reference_pid=%u reference_kind=%u\n",
        commit?"commit":"verify",r.code,r.verified,r.deleted,r.readonly,r.rw_attempted,r.close_uncertain,qualification_stage,scan_pids,scan_lines,scan_fds,reference_pid,reference_kind);
 return r.code;
}
