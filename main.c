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
static U16 msg[4096];
static U32 pos;
static void add(const U16*s){while(*s&&pos<4095)msg[pos++]=*s++;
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

static int cache_watch_start(void),cache_watch_roots_covered(void);
static void cache_watch_stop(void),cache_watch_report(void),cache_postflight(void),cache_postflight_report(void);
#include "listener.h"
#include "wfp_worker.h"
#include "ipc.h"
#include "reference.h"
#include "cache_audit.h"
#include "cache_watch.h"
#include "appcontainer.h"
void entry(void){
    int argc=0;
    U16**argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv)ExitProcess(10);
    if(argc==4&&equal_i(argv[1],W("--ac-probe"))){U32 rc=ac_child(argv[2],argv[3]);LocalFree(argv);ExitProcess(rc);return;}
    if(argc==4&&equal_i(argv[1],W("--wfp-worker"))){U32 rc=elevated_worker(argv[2],argv[3]);
        LocalFree(argv);
        ExitProcess(rc);
        return;
    }
    LocalFree(argv);
    if(argc!=1)ExitProcess(10);
    const U16*title=W("TheSep Guard v0.32");
    int selector=MessageBoxW(0,W("Да — AppContainer (новый офлайн-эксперимент).\r\nНет — обычные режимы Guard.\r\nОтмена — выход."),title,0x123);
    if(selector==2)ExitProcess(0);
    int vm=selector==6?0:MessageBoxW(0,W("Ну что, погнали?\r\n\r\nДа — сетевой стенд (только изолированный ПК).\r\nНет — аудит кеша / самотест.\r\nОтмена — выход.\r\n\r\nЭксперимент: только часть CDN, не полная защита."),title,0x123);
    if(vm==2)ExitProcess(0);
    
    if(BCryptOpenAlgorithmProvider(&provider,W("SHA256"),0,0)!=0||!provider){MessageBoxW(0,W("Ошибка открытия SHA-256. Самотест прерван."),title,0x10);
        ExitProcess(1);
    }
    const U8 abc[]={'a','b','c'},expected[]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    U8 actual[32];
    if(!hash(abc,3,actual)||!bytes_eq(actual,expected,32)){MessageBoxW(0,W("Ошибка самотеста SHA-256."),title,0x10);
        BCryptCloseAlgorithmProvider(provider,0);
        ExitProcess(1);
    }
    if(selector==6){appcontainer_mode(title);BCryptCloseAlgorithmProvider(provider,0);ExitProcess(0);return;}
    if(vm==6){int mode=MessageBoxW(0,W("Куда копаем?\r\n\r\nДа — экспериментальный preflight SC2.\r\nНет — контроль CDN без игры.\r\nОтмена — выход."),title,0x23);
        if(mode==6)isolated_mode(title);
        else if(mode==7)reference_mode(title);
        BCryptCloseAlgorithmProvider(provider,0);
        ExitProcess(0);
        return;
    }
    int local=MessageBoxW(0,W("Да — быстрый аудит кеша.\r\nНет — самотест.\r\nОтмена — выход."),title,0x23);
    if(local==6){cache_audit(title);BCryptCloseAlgorithmProvider(provider,0);ExitProcess(0);return;}
    if(local==2){BCryptCloseAlgorithmProvider(provider,0);ExitProcess(0);return;}
    run_suite(hash);
    network_suite(hash);
    proxy_suite(hash);
    shadow_suite();
    rp_selftest();
    int amsi_ok=start_amsi()&&scan_amsi(png_fixture,sizeof(png_fixture));
    stop_amsi();
    BCryptCloseAlgorithmProvider(provider,0);
    int error=failed||net_fail||proxy_fail||shadow_fail||rp_self_bad||!amsi_ok;
    add(error?W("Самотест: что-то пошло не так"):W("Самотест: всё ровно"));
    add(W("\r\n\r\nSHA-256: OK\r\nПроверок ядра: "));
    num(passed);
    add(W("; ошибок: "));
    num(failed);
    add(W("\r\nTCP сценарии: "));
    num(net_pass);
    add(W(" / 6; ошибок: "));
    num(net_fail);
    add(W("\r\nПолитика HTTP-прокси: "));
    num(proxy_pass);
    add(W(" / 15; ошибок: "));
    num(proxy_fail);
    add(W("\r\nAMSI (безвредный PNG): "));
    add(amsi_ok?W("OK — не обнаружено"):W("недоступен / ошибка; сетевой режим запрещён"));
    add(W("\r\nTGA: "));
    num(shadow_ok);
    add(W("/22; DEFLATE: "));
    num(rp_self_ok);
    add(W("/8.\r\nСтендовые тесты; защита игры не активна."));
    MessageBoxW(0,msg,title,error?0x10:0x40);
    ExitProcess(error?1:0);
}
