#include "selftest.h"
#define WINDOWS 1
#include "proxy.h"
typedef void* HANDLE;
#define W(x) ((const U16*)L##x)
extern int BCryptOpenAlgorithmProvider(HANDLE*,const U16*,const U16*,U32),BCryptCloseAlgorithmProvider(HANDLE,U32);
extern int BCryptCreateHash(HANDLE,HANDLE*,U8*,U32,U8*,U32,U32),BCryptHashData(HANDLE,U8*,U32,U32),BCryptFinishHash(HANDLE,U8*,U32,U32),BCryptDestroyHash(HANDLE);
extern int MessageBoxW(void*,const U16*,const U16*,U32);
extern void ExitProcess(U32);
static HANDLE provider;
static int hash(const U8*b,U32 n,U8*d){
    HANDLE h=0;
    if(BCryptCreateHash(provider,&h,0,0,0,0,0)!=0||!h)return 0;
    int ok=BCryptHashData(h,(U8*)b,n,0)==0&&BCryptFinishHash(h,d,32,0)==0;
    BCryptDestroyHash(h);
    return ok;
}
#include "upstream.h"
static U16 msg[32768];
static U32 pos;
static void add(const U16*s){while(*s&&pos<32767)msg[pos++]=*s++;
    msg[pos]=0;
}
static void num(U32 n){U16 s[12];
    U32 i=0;
    do{s[i++]=(U16)('0'+n%10);
        n/=10;
    }while(n);
    while(i){U16 a[]={s[--i],0};
        add(a);
    }}
static int start_wfp(void),stop_wfp(void),game_closed(void),cache_launch_gate(const U16*);
static HANDLE wfp_process;
static U32 filter_lost;
static U32 wfp_result;
#include "route_profiles.h"
#include "ranked_route.h"

static int cache_watch_start(void),cache_watch_roots_covered(void);
static void cache_watch_stop(void),cache_watch_report(void),cache_postflight(void),cache_postflight_report(void);
static int checked_enabled;
#include "ui.h"
#include "listener.h"
#include "wfp_worker.h"
#include "ipc.h"
#include "reference.h"
#include "cache_audit.h"
#include "cache_watch.h"
void entry(void){
    int argc=0;
    U16**argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv)ExitProcess(10);
    if(argc==5&&equal_i(argv[1],W("--wfp-worker"))){U32 rc=elevated_worker(argv[2],argv[3],argv[4]);
        LocalFree(argv);
        ExitProcess(rc);
        return;
    }
    LocalFree(argv);
    if(argc!=1)ExitProcess(10);
    const U16*title=W("TheSep Guard v0.47.2 Alpha");
    int vm=ui_open(1,0);
    if(vm<=0||vm==4){if(vm<0)MessageBoxW(0,W("Не удалось открыть окно Guard."),title,0x10);ExitProcess(0);}
    if(BCryptOpenAlgorithmProvider(&provider,W("SHA256"),0,0)!=0||!provider){MessageBoxW(0,W("Ошибка открытия SHA-256. Самотест прерван."),title,0x10);
        ExitProcess(1);
    }
    const U8 abc[]={'a','b','c'},expected[]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    U8 actual[32];
    if(!hash(abc,3,actual)||!bytes_eq(actual,expected,32)){MessageBoxW(0,W("Ошибка самотеста SHA-256."),title,0x10);
        BCryptCloseAlgorithmProvider(provider,0);
        ExitProcess(1);
    }
    if(vm==1||vm==5){
        checked_enabled=vm==5;
        if(local_pipeline(title,0))isolated_mode(title);
        else MessageBoxW(0,W("Локальный сквозной самотест не пройден. Игра не запущена."),title,0x10);
        BCryptCloseAlgorithmProvider(provider,0);ExitProcess(0);return;
    }
    if(vm==2){cache_audit(title);BCryptCloseAlgorithmProvider(provider,0);ExitProcess(0);return;}
    run_suite(hash);network_suite(hash);proxy_suite(hash);shadow_suite();rp_selftest();
    pos=0;msg[0]=0;add(W("Сквозной локальный тест"));
    add(W("\r\nЯдро/TCP/proxy: "));num(passed);add(W("/"));num(net_pass);add(W("/"));num(proxy_pass);
    add(W("; ошибок: "));num(failed+net_fail+proxy_fail+shadow_fail+rp_self_bad);
    int ok=local_pipeline(title,1)&&!failed&&!net_fail&&!proxy_fail&&!shadow_fail&&!rp_self_bad;

    BCryptCloseAlgorithmProvider(provider,0);ExitProcess(ok?0:1);
}
