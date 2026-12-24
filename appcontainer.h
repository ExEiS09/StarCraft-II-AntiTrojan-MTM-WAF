#ifndef APPCONTAINER_H
#define APPCONTAINER_H
#include "ac_core.h"
extern int CreateAppContainerProfile(const U16*,const U16*,const U16*,void*,U32,void**);
extern int DeleteAppContainerProfile(const U16*);
extern int GetAppContainerFolderPath(const U16*,U16**);
extern int ConvertSidToStringSidW(void*,U16**);
extern void* FreeSid(void*);
extern int EqualSid(void*,void*),IsValidSid(void*);
extern U8* GetSidSubAuthorityCount(void*);
extern U32* GetSidSubAuthority(void*,U32);
extern void CoTaskMemFree(void*);
extern int InitializeProcThreadAttributeList(void*,U32,U32,U64*);
extern int UpdateProcThreadAttribute(void*,U32,U64,void*,U64,void*,U64*);
extern void DeleteProcThreadAttributeList(void*);
extern HANDLE CreateJobObjectW(void*,const U16*);
extern int SetInformationJobObject(HANDLE,U32,void*,U32),IsProcessInJob(HANDLE,HANDLE,int*),TerminateJobObject(HANDLE,U32),TerminateProcess(HANDLE,U32);
extern U32 ResumeThread(HANDLE),GetWindowsDirectoryW(U16*,U32);
typedef struct {void*sid,*caps;U32 count,reserved;} AcCaps;
typedef struct {Startup startup;void*attrs;} AcStartup;
typedef struct {U64 process_time,job_time;U32 flags,pad0;U64 minimum,maximum;U32 active,pad1;U64 affinity;U32 priority,scheduling;U64 io[6],memory[4];} AcJobLimits;
_Static_assert(sizeof(AcCaps)==24,"SECURITY_CAPABILITIES");
_Static_assert(sizeof(AcStartup)==112,"STARTUPINFOEXW");
_Static_assert(sizeof(AcJobLimits)==144,"JOBOBJECT_EXTENDED_LIMIT_INFORMATION");
static U8 ac_token_buf[4096] __attribute__((aligned(8)));
static U8 ac_attributes[8192] __attribute__((aligned(16)));
static U16 ac_name[65],ac_folder[1024],ac_probe_exe[1024],ac_private[1024],ac_cmd[2200],ac_env[8192];
static U16 ac_win[1024],ac_system[1024];
static void*ac_sid;
static U32 ac_tok_is,ac_tok_caps,ac_tok_integrity,ac_tok_sid,ac_tok_job;
static U32 ac_wait,ac_exit_known;
static U32 ac_control_before,ac_control_after,ac_pending,ac_policy_ok,ac_policy_count,ac_policy_match,ac_policy_error,ac_offline_checks,ac_offline_bad,ac_offline_error,ac_offline_stop,ac_offline_offer;
extern HANDLE GetProcessHeap(void);
extern int HeapFree(HANDLE,U32,void*);
extern U32 GetAdaptersAddresses(U32,U32,void*,void*,U32*);
typedef struct {void*sid;U32 attributes,pad;} AcSidAttribute;
typedef U32(*AcGetConfig)(U32*,AcSidAttribute**);
typedef struct AcAdapter {U32 length,index;struct AcAdapter*next;void*name,*unicast,*anycast,*multicast,*dns,*suffix,*description,*friendly;U8 physical[8];U32 physical_len,flags,mtu,type,status;} AcAdapter;
_Static_assert(__builtin_offsetof(AcAdapter,type)==100,"IP_ADAPTER_ADDRESSES IfType");
_Static_assert(__builtin_offsetof(AcAdapter,status)==104,"IP_ADAPTER_ADDRESSES OperStatus");
static U8 ac_adapter_buf[262144] __attribute__((aligned(8)));
static int ac_offline_interfaces(void){
    U32 n=sizeof(ac_adapter_buf),seen=0,loop=0;ac_offline_checks++;ac_offline_bad=0;
    ac_offline_error=GetAdaptersAddresses(0,0x12f,0,ac_adapter_buf,&n);
    if(ac_offline_error||n>sizeof(ac_adapter_buf)||n<108)return 0;
    U64 base=(U64)ac_adapter_buf;
    AcAdapter*a=(AcAdapter*)ac_adapter_buf;
    while(a){
        U64 ptr=(U64)a;
        if(++seen>4096||ptr<base||ptr-base>n-108||(ptr&7)||a->length<108||a->length>n-(ptr-base)){ac_offline_error=13;return 0;}
        if(a->type==24)loop++;
        if(!ac_offline_adapter(a->type,a->status))ac_offline_bad++;
        a=a->next;
    }
    if(!loop){ac_offline_error=13;return 0;}
    return !ac_offline_bad;
}
static int ac_read_exemptions(void){
    ac_policy_ok=ac_policy_match=ac_policy_count=0;ac_policy_error=0;
    HANDLE dll=LoadLibraryExW(W("FirewallAPI.dll"),0,0x800);
    if(!dll){ac_policy_error=GetLastError();return 0;}
    AcGetConfig query=(AcGetConfig)GetProcAddress(dll,"NetworkIsolationGetAppContainerConfig");
    AcSidAttribute*items=0;U32 n=0;
    if(!query){ac_policy_error=GetLastError();FreeLibrary(dll);return 0;}
    ac_policy_error=query(&n,&items);ac_policy_count=n;
    if(!ac_policy_error&&n<=65536&&(!n||items)){
        ac_policy_ok=1;
        for(U32 i=0;i<n;i++){
            if(!items[i].sid||!IsValidSid(items[i].sid)){ac_policy_ok=0;continue;}
            if(EqualSid(items[i].sid,ac_sid))ac_policy_match++;
        }
    }
    if(items&&n<=65536){HANDLE heap=GetProcessHeap();for(U32 i=0;i<n;i++)if(items[i].sid)HeapFree(heap,0,items[i].sid);HeapFree(heap,0,items);}
    FreeLibrary(dll);
    return ac_policy_ok&&!ac_policy_match;
}
typedef struct {U32 attempted,stage,error,wait,exit_known,code,token,job,cleanup,ok;} AcPhase;
static AcPhase ac_phases[5];
static U32 ac_stage,ac_error,ac_token_confirm,ac_job_confirm,ac_exit_code,ac_timeout,ac_cleanup,ac_probe_code,ac_game_attempt,ac_game_stage,ac_game_error,ac_game_exit,ac_game_alive,ac_game_cleanup;
static int ac_cat(U16*d,U32 cap,const U16*s){
    U32 a=length(d),b=length(s);
    if(a+b>=cap)return 0;
    for(U32 i=0;i<=b;i++)d[a+i]=s[i];
    return 1;
}
static void ac_hex(U32 x){
    const U16*digits=W("0123456789ABCDEF");U16 out[11];out[0]='0';out[1]='x';out[10]=0;
    for(U32 i=0;i<8;i++)out[2+i]=digits[(x>>(28-4*i))&15];
    add(out);
}
static int ac_token_check(HANDLE proc,void*expected,HANDLE job){
    HANDLE token=0;U32 n=0,container=0,caps=~0u,integrity=~0u,same=0;int in_job=0;
    ac_tok_is=ac_tok_sid=ac_tok_job=0;ac_tok_caps=ac_tok_integrity=~0u;
    if(!OpenProcessToken(proc,8,&token))return 0;
    if(!GetTokenInformation(token,29,&container,sizeof(container),&n)||n!=4)goto done;
    if(!GetTokenInformation(token,30,ac_token_buf,sizeof(ac_token_buf),&n)||n<4)goto done;
    caps=*(U32*)ac_token_buf;
    if(!GetTokenInformation(token,31,ac_token_buf,sizeof(ac_token_buf),&n)||n<sizeof(void*))goto done;
    void*sid=*(void**)ac_token_buf;
    if(!sid||!IsValidSid(sid))goto done;
    same=expected?EqualSid(sid,expected):1;
    if(!GetTokenInformation(token,25,ac_token_buf,sizeof(ac_token_buf),&n)||n<16)goto done;
    void*level=*(void**)ac_token_buf;
    if(!level||!IsValidSid(level))goto done;
    U8*count=GetSidSubAuthorityCount(level);
    if(!count||!*count)goto done;
    U32*rid=GetSidSubAuthority(level,*count-1);
    if(!rid)goto done;
    integrity=*rid;
    if(!IsProcessInJob(proc,job,&in_job))in_job=0;
    done:CloseHandle(token);
    ac_tok_is=container;ac_tok_caps=caps;ac_tok_integrity=integrity;ac_tok_sid=same;ac_tok_job=!!in_job;
    return ac_token_policy(container,caps,same,integrity,!!in_job);
}
typedef struct {U32 count;Sock sockets[64];} AcFdSet;
typedef struct {int sec,usec;} AcTimeval;
_Static_assert(sizeof(AcFdSet)==520,"Win64 fd_set");
_Static_assert(sizeof(AcTimeval)==8,"Win64 timeval");
extern int select(int,AcFdSet*,AcFdSet*,AcFdSet*,const AcTimeval*);
extern int getsockopt(Sock,int,int,char*,int*);
static U32 ac_nonblocking_connect(Sock s,const Address*a){
    U32 one=1;
    if(ioctlsocket(s,0x8004667eu,&one))return AC_PROBE_NET_SETUP_ERROR|((U32)WSAGetLastError()&65535u);
    if(connect(s,a,sizeof(*a))==0)return AC_PROBE_NET_GRANTED;
    U32 e=WSAGetLastError();
    if(e!=10035)return ac_connect_verdict(e?e:1);
    AcFdSet writable={1,{s}},exception={1,{s}};AcTimeval limit={3,0};
    int ready=select(0,0,&writable,&exception,&limit);
    if(ready<=0)return ac_select_verdict(ready,0,0,0,ready<0?WSAGetLastError():0);
    int error=0,n=sizeof(error);
    if(getsockopt(s,0xffff,0x1007,(char*)&error,&n)!=0)return ac_select_verdict(ready,0,0,0,WSAGetLastError());
    if(n!=sizeof(error))return AC_PROBE_NET_STATUS_ERROR;
    return ac_select_verdict(ready,writable.count==1&&writable.sockets[0]==s,exception.count==1&&exception.sockets[0]==s,1,(U32)error);
}
static U32 ac_child(U32 mode,const U16*private_file,const U16*portarg){
    U32 p=0;
    if(!ac_probe_port(portarg,&p)||length(private_file)>1023)return AC_PROBE_ARGUMENTS;
    if(!suffix(private_file,W(".probe"))||!ac_token_check(GetCurrentProcess(),0,0))return AC_PROBE_TOKEN;
    if(mode==1)return AC_PROBE_ENTRY_OK;
    HANDLE f=CreateFileW(private_file,0x80000000u,7,0,3,0x00200000,0);
    if(f!=(HANDLE)-1){CloseHandle(f);return AC_PROBE_FILE_GRANTED;}
    U32 e=GetLastError();if(e!=5)return AC_PROBE_FILE_ERROR|(e&65535u);
    if(mode==2)return AC_PROBE_FILE_DENIED;
    if(mode<3||mode>5)return AC_PROBE_ARGUMENTS;
    static U8 wsa[512] __attribute__((aligned(8)));
    int startup=WSAStartup(0x0202,wsa);
    if(startup)return AC_PROBE_NET_SETUP_ERROR|((U32)startup&65535u);
    if(mode==3){net_stop();return AC_PROBE_NET_INIT_OK;}
    Sock s=socket(2,1,6);
    if(s==BADSOCK){e=WSAGetLastError();net_stop();return AC_PROBE_NET_SETUP_ERROR|(e&65535u);}
    if(mode==4){cleanup_sock(&s);net_stop();return AC_PROBE_SOCKET_OK;}
    Address a;address_init(&a);a.port=(U16)((p>>8)|(p<<8));
    U32 result=ac_nonblocking_connect(s,&a);
    cleanup_sock(&s);net_stop();
    return result;
}
static int ac_envadd(U32*pos,const U16*name,const U16*value){
    U32 n=length(name),m=length(value);
    if(*pos+n+m+3>=8192)return 0;
    for(U32 i=0;i<n;i++)ac_env[(*pos)++]=name[i];
    ac_env[(*pos)++]='=';
    for(U32 i=0;i<m;i++)ac_env[(*pos)++]=value[i];
    ac_env[(*pos)++]=0;ac_env[*pos]=0;
    return 1;
}
static int ac_environment(void){
    U32 w=GetWindowsDirectoryW(ac_win,1024),s=GetSystemDirectoryW(ac_system,1024),p=0;
    if(!w||w>=1024||!s||s>=1024)return 0;
    return ac_envadd(&p,W("APPDATA"),ac_folder)&&ac_envadd(&p,W("LOCALAPPDATA"),ac_folder)&&
        ac_envadd(&p,W("PATH"),ac_system)&&ac_envadd(&p,W("SystemRoot"),ac_win)&&
        ac_envadd(&p,W("TEMP"),ac_folder)&&ac_envadd(&p,W("TMP"),ac_folder)&&
        ac_envadd(&p,W("USERPROFILE"),ac_folder)&&ac_envadd(&p,W("windir"),ac_win);
}
static int ac_make_profile(void){
    U8 random[16];U16 hex[33];ac_stage=1;
    if(BCryptGenRandom(0,random,16,2))return 0;
    for(U32 i=0;i<16;i++){hex[i*2]=hexdigit(random[i]>>4);hex[i*2+1]=hexdigit(random[i]&15);}hex[32]=0;wipe(random,16);
    if(!ac_cat(ac_name,65,W("TheSepGuard.V323."))||!ac_cat(ac_name,65,hex))return 0;
    ac_stage=2;int hr=CreateAppContainerProfile(ac_name,W("TheSep Guard v0.32.3 test"),W("Temporary zero capability test"),0,0,&ac_sid);
    if(hr!=0||!ac_sid){ac_error=(U32)hr;ac_sid=0;return 0;}
    ac_stage=3;U16*sidtext=0,*folder=0;
    if(!ConvertSidToStringSidW(ac_sid,&sidtext)){ac_error=GetLastError();return 0;}
    hr=GetAppContainerFolderPath(sidtext,&folder);
    LocalFree(sidtext);
    if(hr||!folder){ac_error=(U32)hr;return 0;}
    int ok=ac_cat(ac_folder,1024,folder);CoTaskMemFree(folder);
    if(!ok)return 0;
    U32 attr=GetFileAttributesW(ac_folder);
    if(attr==0xffffffffu||(attr&0x410)!=16){ac_error=GetLastError();return 0;}
    return ac_environment();
}
static int ac_copy_probe(void){
    ac_stage=4;
    if(!ownpath()||!ac_cat(ac_probe_exe,1024,ac_folder)||!ac_cat(ac_probe_exe,1024,W("\\guard-probe.exe")))return 0;
    HANDLE src=CreateFileW(own_path,0x80000000u,1,0,3,0x00200000,0),dst=(HANDLE)-1;
    if(src==(HANDLE)-1){ac_error=GetLastError();return 0;}
    CacheInfo info;U32 used=0;int ok=0;static U8 part[16384];
    if(!GetFileInformationByHandle(src,&info)||info.attr&0x410||info.high||!info.low||info.low>2097152)goto done;
    dst=CreateFileW(ac_probe_exe,0x40000000u,0,0,1,0x80,0);
    if(dst==(HANDLE)-1)goto done;
    while(used<info.low){
        U32 want=info.low-used,got=0,written=0;if(want>sizeof(part))want=sizeof(part);
        if(!ReadFile(src,part,want,&got,0)||got!=want||!WriteFile(dst,part,got,&written,0)||written!=got)goto done;
        used+=got;
    }
    ok=1;
    done:if(!ok)ac_error=GetLastError();
    wipe(part,sizeof(part));CloseHandle(src);if(dst!=(HANDLE)-1){CloseHandle(dst);if(!ok)DeleteFileW(ac_probe_exe);}
    return ok;
}
static int ac_probe_file(void){
    ac_stage=5;U32 n=GetTempPathW(1024,ac_private);
    if(!n||n>=1024||!ac_cat(ac_private,1024,ac_name)||!ac_cat(ac_private,1024,W(".probe")))return 0;
    HANDLE f=CreateFileW(ac_private,0x40000000u,0,0,1,0x80,0);
    if(f==(HANDLE)-1){ac_error=GetLastError();return 0;}
    U32 written=0;int ok=WriteFile(f,"G",1,&written,0)&&written==1;CloseHandle(f);
    if(ok){f=CreateFileW(ac_private,0x80000000u,7,0,3,0x00200000,0);ok=f!=(HANDLE)-1;if(ok)CloseHandle(f);}
    if(!ok){ac_error=GetLastError();DeleteFileW(ac_private);}
    return ok;
}
static int ac_launch(const U16*app,U16*cmd,const U16*directory,U32 wait_ms,int game){
    AcCaps caps={ac_sid,0,0,0};AcJobLimits limits={0};AcStartup st={0};ProcInfo pi={0};
    HANDLE job=0;U64 attrsize=0;U32 policy=1;int attributes=0,ok=0,joined=0;
    ac_stage=6;ac_error=ac_token_confirm=ac_job_confirm=ac_exit_known=ac_timeout=ac_cleanup=0;
    ac_wait=ac_exit_code=~0u;
    job=CreateJobObjectW(0,0);limits.flags=0x2000;
    if(!job||!SetInformationJobObject(job,9,&limits,sizeof(limits)))goto done;
    ac_stage=7;InitializeProcThreadAttributeList(0,3,0,&attrsize);
    if(!attrsize||attrsize>sizeof(ac_attributes)||!InitializeProcThreadAttributeList(ac_attributes,3,0,&attrsize))goto done;
    attributes=1;
    if(!UpdateProcThreadAttribute(ac_attributes,0,AC_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),0,0)||
       !UpdateProcThreadAttribute(ac_attributes,0,AC_ATTRIBUTE_JOB_LIST,&job,sizeof(job),0,0)||
       !UpdateProcThreadAttribute(ac_attributes,0,AC_ATTRIBUTE_CHILD_POLICY,&policy,sizeof(policy),0,0))goto done;
    st.startup.cb=sizeof(st);st.attrs=ac_attributes;
    ac_stage=8;
    if(!CreateProcessW(app,cmd,0,0,0,0x00080404u,ac_env,directory,&st.startup,&pi))goto done;
    ac_stage=9;
    if(!IsProcessInJob(pi.process,job,&joined)||!joined)goto done;
    ac_job_confirm=1;
    if(!ac_token_check(pi.process,ac_sid,job)){SetLastError(5);goto done;}
    ac_token_confirm=1;
    ac_stage=10;
    if(game&&(!ac_read_exemptions()||!ac_offline_interfaces())){ac_offline_stop=1;SetLastError(5);goto done;}
    if(ResumeThread(pi.thread)!=1)goto done;
    ac_stage=11;
    if(game){
        U64 end=GetTickCount64()+wait_ms;
        do{
            if(!ac_offline_interfaces()){ac_offline_stop=1;SetLastError(5);goto done;}
            U64 now=GetTickCount64();if(now>=end){ac_wait=258;break;}
            U32 slice=(U32)(end-now);if(slice>250)slice=250;
            ac_wait=WaitForSingleObject(pi.process,slice);
        }while(ac_wait==258);
    }else ac_wait=WaitForSingleObject(pi.process,wait_ms);
    if(ac_wait==258){ac_timeout=1;ok=1;}
    else if(ac_wait==0&&GetExitCodeProcess(pi.process,&ac_exit_code)){ac_exit_known=1;ok=1;}
    done:if(!ok)ac_error=GetLastError();
    if(pi.process){
        if(WaitForSingleObject(pi.process,0)!=0){
            if(joined)TerminateJobObject(job,0xAC3200FFu);
            else TerminateProcess(pi.process,0xAC3200FFu);
        }
        ac_cleanup=WaitForSingleObject(pi.process,5000)==0;
        CloseHandle(pi.thread);CloseHandle(pi.process);
    }else ac_cleanup=1;
    if(attributes)DeleteProcThreadAttributeList(ac_attributes);
    if(job)CloseHandle(job);
    return ok&&ac_cleanup&&ac_token_confirm&&ac_job_confirm;
}
static int ac_control_connect(Sock l,const Address*a){
    Sock c=socket(2,1,6),r=BADSOCK;int ok=0;
    if(c==BADSOCK||ac_nonblocking_connect(c,a)!=AC_PROBE_NET_GRANTED)goto done;
    AcFdSet rd={1,{l}};AcTimeval tm={1,0};
    if(select(0,&rd,0,0,&tm)!=1||rd.count!=1||rd.sockets[0]!=l)goto done;
    r=accept(l,0,0);ok=r!=BADSOCK;
    done:cleanup_sock(&r);cleanup_sock(&c);return ok;
}
static int ac_loopback_probe(void){
    Sock l=BADSOCK,c=BADSOCK,r=BADSOCK;int ok=0;
    ac_stage=12;
    if(!net_start())return 0;
    Address a;address_init(&a);int n=sizeof(a);
    l=socket(2,1,6);
    if(l==BADSOCK||!exclusive(l)||bind(l,&a,sizeof(a))||getsockname(l,&a,&n)||listen(l,2))goto done;
    ac_control_before=ac_control_connect(l,&a);if(!ac_control_before)goto done;
    U32 p=port(a.port);U16 digits[8],out[8];U32 size=0;
    if(p<1024)goto done;
    do{digits[size++]=(U16)('0'+p%10);p/=10;}while(p);
    for(U32 i=0;i<size;i++)out[i]=digits[size-1-i];
    out[size]=0;
    for(U32 mode=1;mode<=5;mode++){
        AcPhase *phase=&ac_phases[mode-1];
        const U16 *flag=mode==1?W("--ac-entry "):mode==2?W("--ac-file "):mode==3?W("--ac-net-init "):mode==4?W("--ac-socket "):W("--ac-probe ");
        ac_cmd[0]=0;
        if(!ac_cat(ac_cmd,2200,W("\""))||!ac_cat(ac_cmd,2200,ac_probe_exe)||!ac_cat(ac_cmd,2200,W("\" "))||
           !ac_cat(ac_cmd,2200,flag)||!ac_cat(ac_cmd,2200,W("\""))||!ac_cat(ac_cmd,2200,ac_private)||
           !ac_cat(ac_cmd,2200,W("\" "))||!ac_cat(ac_cmd,2200,out))goto done;
        phase->attempted=1;
        int launched=ac_launch(ac_probe_exe,ac_cmd,ac_folder,10000,0);
        phase->stage=ac_stage;phase->error=ac_error;phase->wait=ac_wait;
        phase->exit_known=ac_exit_known;phase->code=ac_exit_code;
        phase->token=ac_token_confirm;phase->job=ac_job_confirm;phase->cleanup=ac_cleanup;
        phase->ok=ac_phase_ok(mode,ac_wait,ac_exit_known,ac_exit_code,launched);
        ac_probe_code=ac_exit_code;
        if(!phase->ok&&mode!=5)goto done;
        if(mode==5&&!launched)goto done;
    }
    AcFdSet rd={1,{l}};AcTimeval tm={0,0};
    int pending=select(0,&rd,0,0,&tm);ac_pending=pending==0?0:pending>0?1:2;
    if(!ac_pending)ac_control_after=ac_control_connect(l,&a);
    ok=ac_phases[4].ok&&ac_control_before&&ac_control_after&&!ac_pending;
    done:cleanup_sock(&r);cleanup_sock(&c);cleanup_sock(&l);net_stop();return ok;
}
static void appcontainer_mode(const U16*title){
    if(elevated(GetCurrentProcess())!=0){MessageBoxW(0,W("Запусти Guard обычным пользователем, не администратором."),title,0x10);return;}
    if(MessageBoxW(0,W("AppContainer: временный профиль, ноль разрешений, безопасный самотест файла и loopback. После успеха отдельно предложим запуск SC2 без сети. Никаких изменений прав игры и Windows."),title,0x24)!=6)return;
    int made_probe=0,made_private=0,ok=0;U32 profile_deleted=0;
    if(ac_make_profile()&&(made_probe=ac_copy_probe())&&(made_private=ac_probe_file()))ok=ac_loopback_probe();
    U32 probe_stage=ac_stage,probe_error=ac_error,probe_token=ac_token_confirm,probe_job=ac_job_confirm,probe_cleanup=ac_cleanup;
    if(made_probe)DeleteFileW(ac_probe_exe);
    if(made_private)DeleteFileW(ac_private);
    U32 first=1;for(U32 i=0;i<4;i++)if(!ac_phases[i].ok)first=0;
    int no_exemption=ac_sid&&ac_read_exemptions();
    AcPhase*last=&ac_phases[4];
    ac_offline_offer=ac_offline_candidate(first,last->wait,last->exit_known,last->code,last->cleanup,last->token,last->job,ac_control_before&&ac_control_after&&!ac_pending,no_exemption);
    if(ac_offline_offer){ 
        if(MessageBoxW(0,W("Отдельный тест совместимости SC2 на 20 секунд без сети. Таймаут loopback не считается защитой. Продолжить?\r\n\r\nТолько изолированный тестовый ПК. Отключи Wi-Fi/Ethernet, закрой Battle.net/Agent/SC2. Никакого входа в аккаунт или игротеки. Запуск напрямую, без Battle.net; работа меню не гарантируется."),title,0x124)==6){
            if(!ac_offline_interfaces()){ac_offline_stop=1;MessageBoxW(0,W("Сеть не отключена полностью или состояние неизвестно. SC2 не запускаем."),title,0x30);}
            else if(preflight_processes(title)&&cache_launch_gate(title)&&preflight_processes(title)){
                U32 attr=GetFileAttributesW(game_path);
                if(attr!=0xffffffffu&&!(attr&0x410)){
                    ac_game_attempt=1;
                    int launched=ac_launch(game_path,0,W("C:\\Program Files (x86)\\StarCraft II\\Versions\\Base98745"),20000,1);
                    ac_game_stage=ac_stage;ac_game_error=ac_error;ac_game_exit=ac_exit_code;ac_game_alive=ac_timeout;ac_game_cleanup=ac_cleanup;
                    if(!launched)ac_game_alive=0;
                }else{ac_game_attempt=2;ac_game_error=GetLastError();}
            }
        }
    }
    if(ac_sid){
        if((!ac_game_attempt||ac_game_attempt==2||ac_game_cleanup)&&(probe_stage<8||probe_cleanup))profile_deleted=DeleteAppContainerProfile(ac_name)==0;
        FreeSid(ac_sid);ac_sid=0;
    }
    pos=0;msg[0]=0;add(W("AppContainer v0.32.3 — без сети\r\nСамотест: "));add(ok?W("OK"):W("отказ"));
    add(W("\r\nСтадия / код Win32-HRESULT: "));num(probe_stage);add(W(" / "));ac_hex(probe_error);
    add(W("\r\nТокен / Job / завершение: "));num(probe_token);add(W(" / "));num(probe_job);add(W(" / "));num(probe_cleanup);
    for(U32 i=0;i<5;i++){
        AcPhase*p=&ac_phases[i];
        add(i==0?W("\r\nСтарт дочернего процесса: "):i==1?W("\r\nДоступ к файлу: "):i==2?W("\r\nWinsock: "):i==3?W("\r\nСокет: "):W("\r\nLoopback: "));
        if(!p->attempted){add(W("не проверено"));continue;}
        add(p->ok?W("OK"):W("отказ"));
        add(W("; стадия "));num(p->stage);add(W("; wait "));
        if(p->wait==~0u&&p->stage<11)add(W("н/д"));else ac_hex(p->wait);
        add(W("; exit "));if(p->exit_known)ac_hex(p->code);else add(W("н/д"));
        add(W("; Win32 "));ac_hex(p->error);
        add(W("; токен/Job/очистка "));num(p->token);add(W("/"));num(p->job);add(W("/"));num(p->cleanup);
    }
    if(ac_phases[4].exit_known&&ac_phases[4].code==AC_PROBE_NET_TIMEOUT)add(W("\r\nLoopback: ожидание 3 с; запрет не подтверждён."));
    add(W("\r\nКонтроль TCP до/после: "));num(ac_control_before);add(W("/"));num(ac_control_after);add(W("; очередь: "));num(ac_pending);
    add(W("\r\nLoopback-исключения: API/всего/наш SID/ошибка "));num(ac_policy_ok);add(W("/"));num(ac_policy_count);add(W("/"));num(ac_policy_match);add(W("/"));num(ac_policy_error);
    add(W("\r\nОфлайн-тест: допуск/проверки сети/неофлайн/ошибка/стоп "));num(ac_offline_offer);add(W("/"));num(ac_offline_checks);add(W("/"));num(ac_offline_bad);add(W("/"));num(ac_offline_error);add(W("/"));num(ac_offline_stop);
    if(ok)add(W("\r\nЧтение контрольного файла и соединение с loopback запрещены."));
    add(W("\r\nSC2: "));add(!ac_game_attempt?W("не запускался"):ac_game_attempt==2?W("EXE не найден"):ac_game_stage<11?W("запуск не подтверждён"):ac_game_alive?W("процесс прожил 20 секунд"):W("процесс завершился"));
    if(ac_game_attempt){add(W("\r\nСтадия / ошибка / exit code: "));num(ac_game_stage);add(W(" / "));ac_hex(ac_game_error);add(W(" / "));if(ac_exit_known)ac_hex(ac_game_exit);else add(W("н/д"));
        add(W("\r\nТокен / Job / завершение игры: "));num(ac_token_confirm);add(W(" / "));num(ac_job_confirm);add(W(" / "));num(ac_game_cleanup);}
    add(W("\r\nПоследний токен (AC/caps/IL/SID/Job): "));num(ac_tok_is);add(W(" / "));num(ac_tok_caps);add(W(" / "));ac_hex(ac_tok_integrity);add(W(" / "));num(ac_tok_sid);add(W(" / "));num(ac_tok_job);
    add(W("\r\nВременный профиль удалён: "));add(profile_deleted?W("да"):W("нет или не создан"));
    add(W("\r\nСетевой preflight в этом режиме не включался. Игротека не проверена."));
    MessageBoxW(0,msg,title,ok?0x40:0x30);
}
#endif
