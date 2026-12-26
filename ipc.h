#include "drop_win.h"
#include "helper_lifetime.h"
extern HANDLE CreateFileMappingW(HANDLE,void*,U32,U32,U32,const U16*),OpenFileMappingW(U32,int,const U16*);
extern void* MapViewOfFile(HANDLE,U32,U32,U32,U64);
extern int UnmapViewOfFile(const void*);
extern U32 GetCurrentProcessId(void);
extern void SetLastError(U32);
extern HANDLE GetCurrentProcess(void),OpenEventW(U32,int,const U16*);
extern int OpenProcessToken(HANDLE,U32,HANDLE*),GetTokenInformation(HANDLE,U32,void*,U32,U32*);
extern U32 WaitForMultipleObjects(U32,const HANDLE*,int,U32);
extern int GetExitCodeProcess(HANDLE,U32*);
extern int BCryptGenRandom(HANDLE,U8*,U32,U32);
extern const U16* GetCommandLineW(void);
extern U16** CommandLineToArgvW(const U16*,int*);
extern HANDLE LocalFree(HANDLE);
extern int CoInitializeEx(void*,U32);
extern void CoUninitialize(void);
extern U32 GetModuleFileNameW(HANDLE,U16*,U32);
typedef struct {U32 size,mask;
    HANDLE hwnd;
    const U16 *verb,*file,*params,*dir;
    int show;
    HANDLE inst;
    void* item;
    const U16* cls;
    HANDLE key;
    U32 hotkey;
    HANDLE icon,process;
} ShellInfo;
_Static_assert(sizeof(ShellInfo)==112&&__builtin_offsetof(ShellInfo,process)==104,"SHELLEXECUTEINFO");
extern int ShellExecuteExW(ShellInfo*);
static HANDLE wfp_stop,wfp_ready,wfp_diag_map;
static DropSummary* wfp_diag_view;
static U16 own_path[1024];
static int elevated(HANDLE h){HANDLE t=0;
    U32 val=0,ret=0;
    if(!OpenProcessToken(h,8,&t))return -1;
    int ok=GetTokenInformation(t,20,&val,4,&ret);
    CloseHandle(t);
    return ok&&ret==4?(val?1:0):-1;
}
static int ownpath(void){U32 n=GetModuleFileNameW(0,own_path,1024);
    return n&&n<1024;
}
static int valid_nonce(const U16*s){if(length(s)!=32)return 0;
    for(U32 i=0;i<32;i++)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return 0;
    return 1;
}
static U32 decimal_pid(const U16*s){U32 v=0,n=length(s);
    if(!n||n>10)return 0;
    for(U32 i=0;i<n;i++){if(s[i]<'0'||s[i]>'9')return 0;
        U32 d=s[i]-'0';
        if(v>(0xffffffffu-d)/10)return 0;
        v=v*10+d;
    }return v;
}
static void append16(U16*d,U32*at,const U16*s){while(*s)d[(*at)++]=*s++;
    d[*at]=0;
}
static void eventname(U16*d,const U16*nonce,const U16*suffix){U32 at=0;
    append16(d,&at,W("Local\\TheSepGuard-"));
    append16(d,&at,nonce);
    append16(d,&at,suffix);
}
static void close_ipc(void){if(wfp_diag_view)UnmapViewOfFile(wfp_diag_view);
    if(wfp_diag_map)CloseHandle(wfp_diag_map);
    wfp_diag_map=0;wfp_diag_view=0;
    if(wfp_process)CloseHandle(wfp_process);
    if(wfp_stop)CloseHandle(wfp_stop);
    if(wfp_ready)CloseHandle(wfp_ready);
    wfp_process=wfp_stop=wfp_ready=0;
}
static int stop_wfp(void){
    if(!wfp_process){close_ipc();
        return 0;
    }
    if(wfp_stop)SetEvent(wfp_stop);
    if(WaitForSingleObject(wfp_process,15000)!=0||!GetExitCodeProcess(wfp_process,&wfp_result)){close_ipc();
        return 0;
    }
    if(wfp_diag_view&&wfp_diag_view->magic==DROP_MAGIC&&wfp_diag_view->status<=DROP_LIMIT&&wfp_diag_view->used<=DROP_ROWS&&wfp_diag_view->ranked.used<=RANK_ROWS&&wfp_diag_view->ranked.status<=DROP_LIMIT)drop_report=*wfp_diag_view;
    close_ipc();
    return helper_rollback_confirmed(wfp_result);
}
static int start_wfp(void){
    wfp_result=0xffffffffu;
    if(elevated(GetCurrentProcess())!=0||!ownpath())return 0;
    U8 rand[16];
    if(BCryptGenRandom(0,rand,16,2))return 0;
    U16 nonce[33],name[80],args[100],pidstr[12];
    const U16*digits=W("0123456789abcdef");
    for(U32 i=0;i<16;i++){nonce[2*i]=digits[rand[i]>>4];
        nonce[2*i+1]=digits[rand[i]&15];
    }nonce[32]=0;
    eventname(name,nonce,W("-ready"));
    SetLastError(0);
    wfp_ready=CreateEventW(0,1,0,name);
    if(!wfp_ready||GetLastError()==183)goto fail;
    eventname(name,nonce,W("-stop"));
    SetLastError(0);
    wfp_stop=CreateEventW(0,1,0,name);
    if(!wfp_stop||GetLastError()==183)goto fail;
    eventname(name,nonce,W("-netdiag"));
    SetLastError(0);
    wfp_diag_map=CreateFileMappingW((HANDLE)-1,0,4,0,sizeof(DropSummary),name);
    if(wfp_diag_map&&GetLastError()!=183)wfp_diag_view=MapViewOfFile(wfp_diag_map,4,0,0,sizeof(DropSummary));
    else if(wfp_diag_map){CloseHandle(wfp_diag_map);wfp_diag_map=0;}
    U32 v=GetCurrentProcessId(),n=0,at=0;
    do{pidstr[n++]=(U16)('0'+v%10);
        v/=10;
    }while(v);
    append16(args,&at,W("--wfp-worker "));
    while(n)args[at++]=pidstr[--n];
    args[at]=0;
    append16(args,&at,W(" "));
    append16(args,&at,nonce);
    append16(args,&at,checked_enabled?W(" checked"):W(" strict"));
    ShellInfo si;
    zero(&si,sizeof(si));
    si.size=sizeof(si);
    si.mask=0x140;
    si.verb=W("runas");
    si.file=own_path;
    si.params=args;
    si.show=0;
    int ci=CoInitializeEx(0,2);
    int launched=ShellExecuteExW(&si);
    if(ci>=0)CoUninitialize();
    if(!launched||!si.process)goto fail;
    wfp_process=si.process;
    HANDLE handles[2]={wfp_process,wfp_ready};
    if(WaitForMultipleObjects(2,handles,0,60000)!=1||WaitForSingleObject(wfp_process,0)!=258)goto fail;
    return 1;
    fail:stop_wfp();
    return 0;
}
static U32 elevated_worker(const U16*pid_arg,const U16*nonce,const U16*mode){
    int ranked=equal_i(mode,W("checked"));
    if(!ranked&&!equal_i(mode,W("strict")))return 10;
    U32 profile=ranked?PROFILE_RANKED:PROFILE_LOCAL,count=session_filter_count(ranked);
    U32 pid=decimal_pid(pid_arg);
    if(!pid||!valid_nonce(nonce)||!ownpath()||elevated(GetCurrentProcess())!=1)return 10;
    HANDLE parent=OpenProcess(0x101000,0,pid),ready=0,stop=0,h=0;
    U64 ids[RANK_FILTER_COUNT];
    U32 rc=10,outcome=0xffffffffu;
    DropTime started={0},ended={0};
    HANDLE diag=0;DropSummary*view=0;
    if(!parent)goto done;
    U16 parentpath[1024],name[80];
    U32 len=1024;
    if(!QueryFullProcessImageNameW(parent,0,parentpath,&len)||len>=1024)goto done;
    parentpath[len]=0;
    if(!equal_i(parentpath,own_path)||WaitForSingleObject(parent,0)!=258)goto done;
    if(elevated(parent)!=0)goto done;
    eventname(name,nonce,W("-ready"));
    ready=OpenEventW(2,0,name);
    eventname(name,nonce,W("-stop"));
    stop=OpenEventW(0x100000,0,name);
    if(!ready||!stop||WaitForSingleObject(stop,0)!=258)goto done;
    eventname(name,nonce,W("-netdiag"));
    diag=OpenFileMappingW(2,0,name);
    if(diag)view=MapViewOfFile(diag,2,0,0,sizeof(DropSummary));
    if(!wfp_selftest()){wfp_fail(W("Самотест WFP не пройден."));
        rc=11;
        goto done;
    }
    if(WaitForSingleObject(parent,0)!=258||WaitForSingleObject(stop,0)!=258)goto done;
    const U16*path=game_path;
    U32 attr=GetFileAttributesW(path);
    if(attr==0xffffffffu||(attr&0x410)||!game_closed()){rc=12;
        goto done;
    }
    if(!install_strict(path,1119,8573,profile,&h,ids)){wfp_fail(W("Не удалось установить или проверить фильтры."));
        rc=13;
        goto done;
    }
    GetSystemTimeAsFileTime(&started);
    if(!SetEvent(ready)){rc=14;
        goto cleanup;
    }
    outcome=helper_wait_end(WaitForMultipleObjects,parent,stop);
    GetSystemTimeAsFileTime(&ended);
    rc=helper_wait_result(outcome);
    cleanup:if(!remove_verify(h,ids,count)){rc=16;
    }h=0;
    if(!rc&&outcome==1&&view&&WaitForSingleObject(parent,0)==258){
        DropSummary local;read_drops(&local,path,ids,count,started,ended);
        *view=local;
    }
    done:if(view)UnmapViewOfFile(view);
    if(diag)CloseHandle(diag);
    if(stop)CloseHandle(stop);
    if(ready)CloseHandle(ready);
    if(parent)CloseHandle(parent);
    return rc;
}
