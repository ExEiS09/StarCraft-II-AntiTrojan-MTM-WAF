#ifndef CACHE_WATCH_H
#define CACHE_WATCH_H
#include "retry_queue.h"
typedef struct {U64 internal,high;U32 offset,offset_high;HANDLE event;} WatchOverlap;
_Static_assert(sizeof(WatchOverlap)==32,"OVERLAPPED");
extern int ResetEvent(HANDLE),CancelIoEx(HANDLE,WatchOverlap*),GetOverlappedResult(HANDLE,WatchOverlap*,U32*,int);
extern int ReadDirectoryChangesW(HANDLE,void*,U32,int,U32,U32*,WatchOverlap*,void*);
extern U32 WaitForMultipleObjects(U32,const HANDLE*,int,U32);
typedef struct {HANDLE dir,event;WatchOverlap ov;U16 root[1024];U8 buf[65536] __attribute__((aligned(8)));int pending;} CacheWatch;
static CacheWatch cw[4];
static HANDLE cw_thread;
extern U32 GetTempPathW(U32,U16*);
extern int CreateDirectoryW(const U16*,void*),WriteFile(HANDLE,const void*,U32,U32*,void*),DeleteFileW(const U16*),RemoveDirectoryW(const U16*);
static U32 cw_test_ok;
static U32 cw_count,cw_missing,cw_errors,cw_events,cw_checked,cw_unavailable,cw_alerts,cw_maps,cw_wows,cw_partial;
static U64 cw_read_bytes;
static RetryQueue cw_queue;
static U32 cw_deferred,cw_deferred_recovered,cw_last_winerror,cw_last_busy_code,cw_last_busy_kind,cw_busy_resource;
static U32 cw_merged,cw_retried,cw_recovered,cw_gone,cw_busy,cw_other,cw_dirs,cw_reparse,cw_pending;
static U8 cw_file[CAP];
static U16 cw_path[1024];
static int cw_append(U16*d,const U16*s){
    U32 a=length(d),b=length(s);
    if(a+b>=1024)return 0;
    for(U32 i=0;i<=b;i++)d[a+i]=s[i];
    return 1;
}
static int cw_arm(CacheWatch*w){
    if(!ResetEvent(w->event))return 0;
    w->ov=(WatchOverlap){.event=w->event};
    if(!ReadDirectoryChangesW(w->dir,w->buf,sizeof(w->buf),1,0x1b,0,&w->ov,0))return 0;
    w->pending=1;return 1;
}
static void cw_close(CacheWatch*w){
    if(w->pending){U32 got=0;CancelIoEx(w->dir,&w->ov);GetOverlappedResult(w->dir,&w->ov,&got,1);w->pending=0;}
    if(w->dir&&w->dir!=(HANDLE)-1)CloseHandle(w->dir);
    if(w->event)CloseHandle(w->event);
    w->dir=w->event=0;
}
static int cw_add(const U16*p){
    U32 a=GetFileAttributesW(p);
    if(a==0xffffffffu){U32 e=GetLastError();if(e==2||e==3){cw_missing++;return 1;}return 0;}
    if(!(a&16)||(a&0x400))return 0;
    for(U32 i=0;i<cw_count;i++)if(equal_i(cw[i].root,p))return 1;
    if(cw_count>=4)return 0;
    CacheWatch*w=&cw[cw_count];
    if(!cw_append(w->root,p))return 0;
    w->dir=CreateFileW(p,1,7,0,3,0x42200000u,0);
    if(w->dir==(HANDLE)-1)return 0;
    w->event=CreateEventW(0,1,0,0);
    if(!w->event||!cw_arm(w)){cw_close(w);return 0;}
    cw_count++;return 1;
}
static int cw_roots(const U16*var){
    static U16 base[1024],path[1024];
    U32 n=GetEnvironmentVariableW(var,base,1024);
    if(!n||n>=1024)return 0;
    const U16*ends[]={W("\\Blizzard Entertainment\\Battle.net\\Cache"),W("\\BlizzardEntertainment\\Battle.net\\Cache")};
    for(U32 i=0;i<2;i++){path[0]=0;if(!cw_append(path,base)||!cw_append(path,ends[i])||!cw_add(path))return 0;}
    return 1;
}
enum WatchInspect {WI_OK,WI_GONE,WI_BUSY,WI_OTHER,WI_DIR,WI_REPARSE,WI_ALERT,WI_LIMIT};
static enum WatchInspect cw_winerror(U32 e){
    cw_last_winerror=e;
    if(e==32||e==33){cw_last_busy_kind=1;cw_last_busy_code=e;}
    return e==2||e==3?WI_GONE:e==32||e==33?WI_BUSY:WI_OTHER;
}
static int cw_event(const U16*rel,U32 action,void*ctx){
    CacheWatch*w=ctx;cw_events++;
    if(__atomic_load_n(&np_watch_preview,__ATOMIC_ACQUIRE)&&suffix(rel,W(".s2mv"))){
        if(action==1||action==3||action==5){
            cache_preview_changed++;
            U8 d[32];U32 n;
            if(!checked_enabled||!cp_name_digest(rel,d)||!cp_find(&checked_ledger,d,&n)){cw_alerts++;return 1;}
        }else if(checked_enabled)return 0;
    }
    if(cw_events>100000)return 1;
    if(ioc_name(rel)){cw_alerts++;return 1;}
    if(suffix(rel,W(".s2ma")))cw_maps++;
    if(suffix(rel,W(".wows")))cw_wows++;
    enum RetryResult r=retry_add(&cw_queue,(U32)(w-cw),rel,GetTickCount64());
    if(r==RETRY_MERGED)cw_merged++;
    return r==RETRY_FULL;
}
static enum WatchInspect cw_inspect(const RetryItem*item){
    if(item->root>=cw_count)return WI_OTHER;
    CacheWatch*w=&cw[item->root];
    const U16*rel=item->name;
    cw_path[0]=0;
    if(!cw_append(cw_path,w->root)||!cw_append(cw_path,W("\\"))||!cw_append(cw_path,rel))return WI_OTHER;
    U32 rootattr=GetFileAttributesW(w->root);
    if(rootattr==0xffffffffu)return cw_winerror(GetLastError());
    if((rootattr&0x410)!=16)return WI_REPARSE;
    U32 start=length(w->root)+1;
    for(U32 i=start;cw_path[i];i++)if(cw_path[i]=='\\'){
        cw_path[i]=0;U32 a=GetFileAttributesW(cw_path);U32 err=GetLastError();cw_path[i]='\\';
        if(a==0xffffffffu)return cw_winerror(err);
        if(!(a&16)||(a&0x400))return WI_REPARSE;
    }
    U32 a=GetFileAttributesW(cw_path);
    if(a==0xffffffffu)return cw_winerror(GetLastError());
    if(a&0x400)return WI_REPARSE;
    if(a&16)return WI_DIR;
    HANDLE h=CreateFileW(cw_path,0x80000000u,7,0,3,0x00200000u,0);
    if(h==(HANDLE)-1)return cw_winerror(GetLastError());
    CacheInfo info;U32 got=0,flags=0;enum WatchInspect result=WI_OTHER;
    if(!GetFileInformationByHandle(h,&info)){result=cw_winerror(GetLastError());goto done;}
    if(info.attr&0x410){result=WI_REPARSE;goto done;}
    U64 size=((U64)info.high<<32)|info.low;
    int meta=suffix(rel,W(".s2mh"))||suffix(rel,W(".s2ml"));
    int preview=checked_enabled&&__atomic_load_n(&np_watch_preview,__ATOMIC_ACQUIRE)&&suffix(rel,W(".s2mv"));
    U8 expected[32];U32 preview_size=0;
    if(preview){
        if(!cp_name_digest(rel,expected)||!cp_find(&checked_ledger,expected,&preview_size)){result=WI_ALERT;goto done;}
        if(size!=preview_size){result=WI_BUSY;goto done;}
    }
    U32 want=(size<128?(U32)size:128);
    if(meta||size==21504)want=size<CA_META_CAP?(U32)size:CA_META_CAP;
    if(preview)want=preview_size;
    if(cw_read_bytes+want>CA_EXTRA_CAP){result=WI_LIMIT;goto done;}
    cw_read_bytes+=want;
    if(want&&!ReadFile(h,cw_file,want,&got,0)){result=cw_winerror(GetLastError());goto done;}
    if(got!=want){cw_last_busy_kind=2;cw_last_busy_code=0;result=WI_BUSY;goto done;}
    flags=cache_header_flags(rel,size,cw_file,got);
    if(meta&&cache_ref_ioc(cw_file,got))flags|=CACHE_IOC_BODY;
    if(size==21504&&got==size){U8 d[32];int ok=hash(cw_file,got,d);if(ok&&ioc_digest(d))flags|=CACHE_IOC_BODY;wipe(d,32);if(!ok&&!flags)goto done;}
    if(flags){result=WI_ALERT;goto done;}
    CacheInfo after;
    if(!GetFileInformationByHandle(h,&after)){result=cw_winerror(GetLastError());goto done;}
    if(after.low!=info.low||after.high!=info.high||after.write[0]!=info.write[0]||after.write[1]!=info.write[1]){cw_last_busy_kind=3;cw_last_busy_code=0;result=WI_BUSY;goto done;}
    if(preview){
        if(!cp_cache_match(&checked_ledger,expected,cw_file,got,hash)){result=WI_ALERT;goto done;}
        checked_cache_verified++;
    }
    if(meta&&size>want)cw_partial++;
    result=WI_OK;
    done:CloseHandle(h);wipe(cw_file,got);
    return result;
}
static int cw_process(U32 budget,int final){
    for(U32 i=0;i<budget;i++){
        RetryItem*e=retry_next(&cw_queue,final?~0ULL:GetTickCount64());
        if(!e)break;
        enum WatchInspect r=cw_inspect(e);
        if(e->tries)cw_retried++;
        if(r==WI_ALERT){cw_alerts++;return 0;}
        if(r==WI_LIMIT||r==WI_REPARSE){if(r==WI_REPARSE)cw_reparse++;return 0;}
        if(r==WI_OK||r==WI_DIR){
            if(e->tries)cw_recovered++;
            if(e->deferred)cw_deferred_recovered++;
            if(r==WI_OK)cw_checked++;else cw_dirs++;
            retry_remove(&cw_queue,e);continue;
        }
        if(r==WI_BUSY){
            U32 was=e->deferred,is_resource=retry_resource(e->name);
            if(retry_busy(&cw_queue,e,GetTickCount64(),final)){if(!was&&e->deferred)cw_deferred++;continue;}
            cw_busy++;cw_unavailable++;if(is_resource)cw_busy_resource++;
            if(checked_enabled&&suffix(e->name,W(".s2mv"))){cw_alerts++;return 0;}
            if(final)continue;
            return 0;
        }
        if(!final&&retry_later(&cw_queue,e,GetTickCount64()))continue;
        if(final)retry_remove(&cw_queue,e);
        cw_unavailable++;
        if(r==WI_GONE)cw_gone++;
        else {cw_other++;if(checked_enabled&&suffix(e->name,W(".s2mv"))){cw_alerts++;return 0;}if(!final)return 0;}
    }
    return 1;
}
static U32 cw_worker(void*unused){
    (void)unused;HANDLE handles[5];handles[0]=stop_event;
    for(U32 i=0;i<cw_count;i++)handles[i+1]=cw[i].event;
    while(1){
        U32 r=WaitForMultipleObjects(cw_count+1,handles,0,cw_queue.count?100:1000);
        if(r==0){
            cw_pending=cw_queue.count;
            if(!cw_process(RETRY_MAX,1)){if(!cw_alerts)cw_errors++;break;}
            return 0;
        }
        if(r!=258){
            if(r<1||r>cw_count){cw_errors++;break;}
            CacheWatch*w=&cw[r-1];U32 n=0;
            int ok=GetOverlappedResult(w->dir,&w->ov,&n,0);
            if(ok||GetLastError()!=996)w->pending=0;
            if(!ok||!n){cw_errors++;break;}
            int result=parse_events(w->buf,n,cw_event,w);
            if(result||!cw_arm(w)){if(!cw_alerts)cw_errors++;break;}
        }
        if(!cw_process(16,0)){if(!cw_alerts)cw_errors++;break;}
    }
    cw_pending=cw_queue.count;
    SetEvent(stop_event);

    return 0;
}
static void cache_watch_stop(void){
    if(cw_thread){WaitForSingleObject(cw_thread,0xffffffffu);CloseHandle(cw_thread);cw_thread=0;}
    for(U32 i=0;i<cw_count;i++)cw_close(&cw[i]);
}
static int cw_test_event(const U16*rel,U32 action,void*ctx){
    (void)action;
    if(equal_i(rel,W("probe.dat")))*(U32*)ctx=1;
    return 0;
}
static int cw_selftest(void){
    static CacheWatch w;
    static U16 root[1024],file[1024];
    U8 random[16];U32 n=GetTempPathW(1024,root);
    if(!n||n>=1024||BCryptGenRandom(0,random,sizeof(random),2))return 0;
    if(!cw_append(root,W("TheSepGuard-probe-")))return 0;
    U16 hex[33];
    for(U32 i=0;i<16;i++){hex[i*2]=(U16)hexdigit(random[i]>>4);hex[i*2+1]=(U16)hexdigit(random[i]&15);}
    hex[32]=0;wipe(random,16);
    if(!cw_append(root,hex)||!CreateDirectoryW(root,0))return 0;
    int ok=0,created=0;
    w.dir=CreateFileW(root,1,7,0,3,0x42200000u,0);
    if(w.dir==(HANDLE)-1)goto done;
    w.event=CreateEventW(0,1,0,0);
    if(!w.event||!cw_arm(&w))goto done;
    file[0]=0;if(!cw_append(file,root)||!cw_append(file,W("\\probe.dat")))goto done;
    HANDLE h=CreateFileW(file,0x40000000u,0,0,1,0x80,0);
    if(h==(HANDLE)-1)goto done;
    created=1;U32 written=0;
    int write_ok=WriteFile(h,"G",1,&written,0)&&written==1;
    HANDLE blocked=CreateFileW(file,0x80000000u,7,0,3,0x00200000u,0);
    U32 lockerr=GetLastError();
    int lock_ok=blocked==(HANDLE)-1&&(lockerr==32||lockerr==33);
    if(blocked!=(HANDLE)-1)CloseHandle(blocked);
    CloseHandle(h);
    if(!lock_ok)goto done;
    HANDLE released=CreateFileW(file,0x80000000u,7,0,3,0x00200000u,0);
    if(released==(HANDLE)-1)goto done;
    CloseHandle(released);
    if(!write_ok||WaitForSingleObject(w.event,5000)!=0)goto done;
    U32 bytes=0,seen=0;
    if(!GetOverlappedResult(w.dir,&w.ov,&bytes,0))goto done;
    w.pending=0;
    ok=parse_events(w.buf,bytes,cw_test_event,&seen)==0&&seen;
    done:cw_close(&w);
    if(created&&!DeleteFileW(file))ok=0;
    if(!RemoveDirectoryW(root))ok=0;
    return ok;
}
static int cache_watch_start(void){
    if(!(cw_test_ok=cw_selftest()))return 0;
    if(!cw_roots(W("ProgramData"))||!cw_roots(W("LOCALAPPDATA"))||!cw_count){cw_errors++;cache_watch_stop();return 0;}
    cw_thread=CreateThread(0,0,cw_worker,0,0,0);
    if(!cw_thread){cw_errors++;cache_watch_stop();return 0;}
    return 1;
}
static int cache_watch_roots_covered(void){return cw_count&&cw_count==ca_roots;}
static void cache_watch_report(void){
    add(W("\r\nМонитор: самотест "));add(cw_test_ok?W("OK"):W("ошибка"));
    add(W("; каталоги / события / прочитано: "));num(cw_count);add(W(" / "));num(cw_events);add(W(" / "));num(cw_checked);
    add(W("\r\nОбъединено / повторов / восстановлено: "));num(cw_merged);add(W(" / "));num(cw_retried);add(W(" / "));num(cw_recovered);
    add(W("\r\nОтложено занятых / удалось прочитать: "));num(cw_deferred);add(W(" / "));num(cw_deferred_recovered);
    add(W("\r\nНе прочитано (исчезло / занято / другое): "));num(cw_gone);add(W(" / "));num(cw_busy);add(W(" / "));num(cw_other);
    add(W("\r\nЗанятые ресурсы s2*/wows: "));num(cw_busy_resource);
    add(W("; код последней блокировки / тип: "));num(cw_last_busy_code);add(W(" / "));num(cw_last_busy_kind);
    add(W("; последняя ошибка Win32: "));num(cw_last_winerror);
    add(W("\r\nКаталоги / частично / ссылки: "));num(cw_dirs);add(W(" / "));num(cw_partial);add(W(" / "));num(cw_reparse);
    add(W("\r\nТревоги / ошибки / очередь на стопе / остаток: "));num(cw_alerts);add(W(" / "));num(cw_errors);add(W(" / "));num(cw_pending);add(W(" / "));num(cw_queue.count);
    add(W("\r\nСобытия .s2ma / .wows: "));num(cw_maps);add(W(" / "));num(cw_wows);
}
#endif
