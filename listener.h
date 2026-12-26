#include "route.h"
#include "request_meta.h"
#include "route_class.h"
#include "quarantine_candidate.h"
#include "quarantine_win.h"
#include "reference_fixture.h"
#include "wows_core.h"
#include "history_diag.h"
#include "timeline.h"
#include "process_race.h"
#include "drop_core.h"
#include "no_preview.h"
#include "checked_preview.h"
static CheckedLedger checked_ledger;
static U32 checked_attempts,checked_formats[CP_FORMATS],checked_cache_verified;
static CPInfo checked_diag[CP_MAX];
static U32 checked_diag_size[CP_MAX],checked_diag_result[CP_MAX];
#include "no_preview_win.h"
static HistoryBucket history_buckets[H_PHASES];
static U32 history_phase;
static Timeline session_timeline;
static U64 session_epoch;
static U32 error_mark_ms,error_marked;
static U32 stop_reason,stop_ms;
enum {STOP_HELPER=1,STOP_OTHER_PATH,STOP_UNKNOWN_PATH,STOP_SNAPSHOT,STOP_TCP,STOP_PROXY,STOP_PARTIAL,STOP_RESOURCE,STOP_CACHE};
static U32 session_ms(void){return session_epoch?(U32)(GetTickCount64()-session_epoch):0;}
extern HANDLE CreateEventW(void*,int,int,const U16*),CreateThread(void*,U64,U32(*)(void*),void*,U32,U32*);
extern int SetEvent(HANDLE),CloseHandle(HANDLE);
extern U32 WaitForSingleObject(HANDLE,U32);
extern void Sleep(U32);
extern int ioctlsocket(Sock,U32,U32*),WSAGetLastError(void);
extern int SetEnvironmentVariableW(const U16*,const U16*);
extern U32 GetFileAttributesW(const U16*);
typedef struct {U32 cb;
    void *reserved,*desktop,*title;
    U32 x,y,xs,ys,xc,yc,fill,flags;
    U16 show,r2;
    void *pres,*in,*out,*err;
} Startup;
typedef struct {HANDLE process,thread;
    U32 pid,tid;
} ProcInfo;
typedef struct {U32 size,usage,pid;
    U64 heap;
    U32 module,threads,parent;
    int priority;
    U32 flags;
    U16 name[260];
} ProcEntry;
_Static_assert(sizeof(Startup)==104,"STARTUPINFO");
_Static_assert(sizeof(ProcInfo)==24,"PROCESS_INFORMATION");
_Static_assert(sizeof(ProcEntry)==568,"PROCESSENTRY32W");
extern int CreateProcessW(const U16*,U16*,void*,void*,int,U32,void*,const U16*,Startup*,ProcInfo*);
extern HANDLE CreateToolhelp32Snapshot(U32,U32);
extern int Process32FirstW(HANDLE,ProcEntry*),Process32NextW(HANDLE,ProcEntry*);
extern U32 GetExtendedTcpTable(void*,U32*,int,U32,int,U32);
static const U16*const game_path=W("C:\\Program Files (x86)\\StarCraft II\\Versions\\Base98745\\SC2_x64.exe");
static HANDLE stop_event;
static DropSummary drop_report;
static void stop_due(U32 reason){U32 expected=0;if(__atomic_compare_exchange_n(&stop_reason,&expected,reason,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))stop_ms=session_ms();SetEvent(stop_event);}
static U32 path_ok,path_bad,path_unknown,path_gone,path_error,path_stage,path_pid;
static U32 sc2_ports[65536],sc2_est[65536],sc2_loop[65536],udp_samples,udp_errors,udp_seen[3];
extern U32 GetExtendedUdpTable(void*,U32*,int,U32,int,U32);
static Sock listener=BADSOCK;
static U32 received_count,depot_count,strict_count,replies,missing_replies,probe_errors;
static U32 meta_count,meta_reasons[RQ_REASON_COUNT];
static Meta first_meta;
static Candidate captured;
static U32 captured_ok,captured_ioc;
static U32 summary_cache_count,summary_cache_z0,summary_cache_z16;
static U32 candidate_counts[QC_END+1];
static U32 pids[512],groups[512],pid_count,process_samples,tcp_samples,tcp_errors,remote80,remote443,remote_other,local_proxy,sc2_samples;
static U32 tcp_buffer[262144];
static U32 snapshot_error,offpolicy_est_stop,rank_tcp_seen,rank_tcp_est,rank_tcp_unpinned;
static U16 process_names[512][260];
static U32 bygroup[3][4],established[3][3],peer_group[4],depot_peer[4],depot_shape[4];
static U32 peer_buffer[262144];
extern HANDLE OpenProcess(U32,int,U32);
extern int QueryFullProcessImageNameW(HANDLE,U32,U16*,U32*);
static U32 group(const U16*s){if(equal_i(s,W("SC2_x64.exe"))||equal_i(s,W("SC2.exe")))return 0;
    if(equal_i(s,W("Agent.exe")))return 2;
    return 1;
}
static U32 peer_owner(Sock client){
    Address peer;
    int len=sizeof(peer);
    extern int getpeername(Sock,void*,int*);
    if(getpeername(client,&peer,&len)!=0||peer.family!=2)return 3;
    U32 size=sizeof(peer_buffer);
    if(GetExtendedTcpTable(peer_buffer,&size,0,2,5,0)!=0||size<4||size>sizeof(peer_buffer)||peer_buffer[0]>(size-4)/24)return 3;
    for(U32 i=0;i<peer_buffer[0];i++){U32*r=peer_buffer+1+i*6;
        if(r[1]!=peer.addr||(r[2]&65535)!=peer.port||r[3]!=0x0100007f||(r[4]&65535)!=0x7d21)continue;
        HANDLE h=OpenProcess(0x1000,0,r[5]);
        if(!h)return 3;
        U16 path[1024];
        U32 n=1024;
        int ok=QueryFullProcessImageNameW(h,0,path,&n);
        CloseHandle(h);
        if(!ok||n>=1024)return 3;
        path[n]=0;
        U16*name=path;
        for(U32 j=0;j<n;j++)if(path[j]==92||path[j]==47)name=path+j+1;
        if(equal_i(path,game_path))return 0;
        if(equal_i(name,W("Agent.exe")))return 2;
        if(equal_i(name,W("Battle.net.exe"))||equal_i(name,W("Battle.net Launcher.exe"))||equal_i(name,W("SC2Switcher.exe"))||equal_i(name,W("SC2Switcher_x64.exe")))return 1;
        return 3;
    }return 3;
}
static int relevant(const U16*s){
    return equal_i(s,W("Battle.net.exe"))||equal_i(s,W("Battle.net Launcher.exe"))||equal_i(s,W("Agent.exe"))||equal_i(s,W("SC2.exe"))||equal_i(s,W("SC2_x64.exe"))||equal_i(s,W("SC2Switcher.exe"))||equal_i(s,W("SC2Switcher_x64.exe"));
}
static int pid_absent(U32 pid){
    HANDLE h=CreateToolhelp32Snapshot(2,0);if(h==(HANDLE)-1)return -1;
    ProcEntry e;e.size=sizeof(e);int ok=Process32FirstW(h,&e);
    if(!ok){CloseHandle(h);return -1;}
    do{if(e.pid==pid){CloseHandle(h);return 0;}}while(Process32NextW(h,&e));
    U32 code=GetLastError();CloseHandle(h);return code==18?1:-1;
}
static int snapshots(void){
    pid_count=0;
    snapshot_error=0;
    HANDLE h=CreateToolhelp32Snapshot(2,0);
    if(h==(HANDLE)-1){snapshot_error=GetLastError();
        return 0;
    }
    ProcEntry e;
    e.size=sizeof(e);
    int ok=Process32FirstW(h,&e);
    if(ok)do{
        if(relevant(e.name)){
            if(pid_count==512){snapshot_error=0xe0020001u;
                CloseHandle(h);
                return 0;
            }
            U32 j=0;
            while(j<259&&e.name[j]){process_names[pid_count][j]=e.name[j];
                j++;
            }process_names[pid_count][j]=0;
            groups[pid_count]=group(e.name);
            pids[pid_count++]=e.pid;
            if(equal_i(e.name,W("SC2_x64.exe"))||equal_i(e.name,W("SC2.exe"))){
                sc2_samples++;
                HANDLE proc=OpenProcess(0x101000,0,e.pid);
                U16 path[1024];U32 n=1024,code=0,stage=0;enum PathResult result=PATH_UNKNOWN;
                if(!proc){
                    code=GetLastError();stage=1;
                    int absent=(code==87||code==1168)?pid_absent(e.pid):0;
                    result=path_open_failure(code,absent);
                }else{
                    if(!QueryFullProcessImageNameW(proc,0,path,&n)||!n||n>=1024){
                        code=GetLastError();stage=2;
                        result=path_query_failure(WaitForSingleObject(proc,0));
                    }else{path[n]=0;result=equal_i(path,game_path)?PATH_OK:PATH_OTHER;}
                    CloseHandle(proc);
                }
                if(result==PATH_GONE){path_gone++;pid_count--;}
                else if(result==PATH_OK)path_ok++;
                else if(result==PATH_OTHER){path_bad++;path_pid=e.pid;}
                else {path_unknown++;path_error=code;path_stage=stage;path_pid=e.pid;}

            }
        }
    }while(Process32NextW(h,&e));
    U32 err=GetLastError();
    CloseHandle(h);
    if(!ok||err!=18){snapshot_error=err?err:0xe0020002u;
        return 0;
    }return 1;
}
static int owner_group(U32 p){for(U32 i=0;i<pid_count;i++)if(pids[i]==p)return (int)groups[i];
    return -1;
}
static U32 port(U32 raw){return ((raw&255)<<8)|((raw>>8)&255);
}
static void tcp_sample(U32 af){
    U32 size=sizeof(tcp_buffer),row=af==2?6:14;
    if(GetExtendedTcpTable(tcp_buffer,&size,0,af,5,0)!=0||size<4||size>sizeof(tcp_buffer)||tcp_buffer[0]>(size-4)/(row*4)){tcp_errors++;
        return;
    }
    tcp_samples++;
    for(U32 i=0;i<tcp_buffer[0];i++){
        U32 *r=tcp_buffer+1+i*row;
        U32 pid=r[af==2?5:13],p=port(r[af==2?4:11]),state=r[af==2?0:12];
        int g=owner_group(pid);
        if(g<0||!p||state==2)continue;
        int loop=af==2?(r[3]&255)==127:((r[6]==0&&r[7]==0&&r[8]==0&&r[9]==0x01000000)||(r[6]==0&&r[7]==0&&r[8]==0xffff0000&&(r[9]&255)==127));
        if(loop){if(g==0)sc2_loop[p]++;if(p==8573){local_proxy++;
                bygroup[g][3]++;
            }continue;
        }
        if(g==0){sc2_ports[p]++;U32 ip=af==2?mib_ip4(r[3]):0;
            if(p==RANK_ROUTE_PORT){if(af==2&&ranked_pin(ip)){rank_tcp_seen++;if(state==5)rank_tcp_est++;}else rank_tcp_unpinned++;}
            if(state==5){sc2_est[p]++;if(!ranked_tcp_allowed(checked_enabled,af==2,ip,p)){offpolicy_est_stop++;stop_due(STOP_TCP);}}}
        U32 k=p==80?0:p==443?1:2;
        bygroup[g][k]++;
        if(state==5)established[g][k]++;
        if(p==80)remote80++;
        else if(p==443)remote443++;
        else remote_other++;
    }
}
static void udp_sample(U32 af){
    U32 size=sizeof(tcp_buffer),row=af==2?3:7;
    if(GetExtendedUdpTable(tcp_buffer,&size,0,af,1,0)!=0||size<4||size>sizeof(tcp_buffer)||tcp_buffer[0]>(size-4)/(row*4)){
        udp_errors++;return;
    }
    udp_samples++;
    for(U32 i=0;i<tcp_buffer[0];i++){
        U32 *r=tcp_buffer+1+i*row;
        int g=owner_group(r[af==2?2:6]);
        if(g>=0)udp_seen[g]++;
    }
}
static U32 sample_worker(void*unused){
    (void)unused;
    while(WaitForSingleObject(stop_event,0)==258){
        if(wfp_process&&WaitForSingleObject(wfp_process,0)!=258){filter_lost=1;
            stop_due(STOP_HELPER);
            break;
        }
        if(snapshots()){process_samples++;
            if(path_bad||path_unknown){stop_due(path_bad?STOP_OTHER_PATH:STOP_UNKNOWN_PATH);break;}
            tcp_sample(2);
            tcp_sample(23);
            udp_sample(2);udp_sample(23);
        }else{tcp_errors++;stop_due(STOP_SNAPSHOT);}
        if(WaitForSingleObject(stop_event,1000)!=258)break;
    }
    return 0;
}
static U32 sc2_route_classes[RC_COUNT],sc2_shapes[4];
static U32 np_requested[NP_KINDS],np_sent[NP_KINDS],np_reasons[NP_RESULTS],np_attempts,np_blocked_preview,np_other,np_received,np_sent_body,np_sent_head,np_partial,np_last_http,np_last_stage;
static U32 cache_preview_before,cache_preview_after,cache_preview_post_valid,cache_preview_changed,np_watch_preview;
static Sock live_client=BADSOCK;
static int live_active(void){
    return WaitForSingleObject(stop_event,0)==258&&wfp_process&&WaitForSingleObject(wfp_process,0)==258;
}
static int live_delivery_active(void){return live_active()&&live_client!=BADSOCK&&peer_owner(live_client)==0;}
static U32 worker(void*unused){
    (void)unused;
    while(WaitForSingleObject(stop_event,0)==258){
        Sock client=accept(listener,0,0);
        if(client==BADSOCK){if(WSAGetLastError()!=10035){probe_errors++;stop_due(STOP_PROXY);
                break;
            }Sleep(25);
            continue;
        }
        received_count++;
        TimelineRow tr={0};tr.start_ms=session_ms();tr.parse=TL_NO_PARSE;
        U32 phase=__atomic_load_n(&history_phase,__ATOMIC_RELAXED);
        U32 owner=peer_owner(client);
        peer_group[owner]++;
        U32 zero=0;
        int ok=ioctlsocket(client,0x8004667eu,&zero)==0&&set_timeout(client);
        U8 req[REQ_MAX];
        U32 n=0;
        U64 limit=GetTickCount64()+1500;
        Channel down=channel(&client);
        while(ok&&n<sizeof(req)&&GetTickCount64()<limit&&WaitForSingleObject(stop_event,0)==258){
            int got=down.receive(down.ctx,req+n,1);
            if(got!=1)break;
            n++;
            if(n>=4&&req[n-4]==13&&req[n-3]==10&&req[n-2]==13&&req[n-1]==10)break;
        }
        HistoryRow hr={0};
        if(owner==0){hr=history_key(req,n);sc2_route_classes[route_class(req,n)]++;sc2_shapes[request_shape(req,n)]++;}
        Request r;
        enum RequestReason reason=request_reason(req,n,&r);
        if(depot_route(req,n)){depot_count++;
            depot_peer[owner]++;
            depot_shape[request_shape(req,n)]++;
            if(owner==0){if(!meta_count)first_meta=request_meta(req,n);
                meta_count++;
                meta_reasons[reason]++;
                if(!captured_ok){enum CandidateReason qcr=candidate_reason(req,n,&captured);
                    candidate_counts[qcr]++;
                    if(qcr==QC_OK){if(ioc_digest(captured.digest)){captured_ioc++;
                            wipe(&captured,sizeof(captured));
                        }else captured_ok=1;
                    }}}}
        if(reason==RQ_OK)strict_count++;
        U32 delivered=0,alert=0;
        Candidate can={0};
        if(ok&&owner==0)tr.parse=candidate_reason(req,n,&can);
        if(ok&&owner==0&&tr.parse==QC_OK){
            enum NPKind kind=np_kind(&can);
            np_requested[kind]++;
            if(kind==NP_PREVIEW&&!checked_enabled){np_blocked_preview++;tr.decision=NP_TYPE;}
            else if(kind==NP_PREVIEW&&checked_attempts>=CP_MAX){np_blocked_preview++;tr.decision=NP_LIMIT;}
            else if(!np_cap(kind)&&kind!=NP_PREVIEW){np_other++;tr.decision=NP_TYPE;}
            else if(np_attempts>=64||np_received>=NP_TOTAL_CAP||!live_active()){np_reasons[NP_LIMIT]++;tr.decision=NP_LIMIT;if(kind==NP_PREVIEW)np_blocked_preview++;}
            else{
                np_attempts++;if(kind==NP_PREVIEW)checked_attempts++;
                live_client=client;
                NPFetch f=np_fetch(&can,&down,live_delivery_active,NP_TOTAL_CAP-np_received,checked_enabled);
                if(kind==NP_PREVIEW&&f.format<CP_FORMATS){checked_formats[f.format]++;U32 i=checked_attempts-1;checked_diag[i]=f.info;checked_diag_size[i]=f.received;checked_diag_result[i]=f.reason;}
                live_client=BADSOCK;
                tr.decision=f.reason;tr.http=f.http;tr.stage=f.stage;tr.received=f.received;tr.sent=f.receipt.body;
                if(f.reason<NP_RESULTS)np_reasons[f.reason]++;
                np_received+=f.received;np_sent_body+=f.receipt.body;np_sent_head+=f.receipt.header;
                np_last_http=f.http;np_last_stage=f.stage;
                delivered=f.delivery;
                if(delivered==1)np_sent[kind]++;
                if(delivered==2){np_partial++;stop_due(STOP_PARTIAL);}
                if(f.reason==NP_IOC||f.reason==NP_SIGNATURE||f.reason==NP_AMSI){alert=1;stop_due(STOP_RESOURCE);}
            }
        }else if(owner==0)np_other++;
        int preview_missing=!checked_enabled&&np_missing_preview(ok,owner,tr.parse,&can);
        wipe(&can,sizeof(can));wipe(req,sizeof(req));
        if(!delivered){
            if(ok&&np_send_denial(&down,preview_missing)){if(preview_missing){missing_replies++;hr.result=H_MISSING;}else{replies++;hr.result=H_DENIED;}}
            else {probe_errors++;hr.result=H_ERROR;}
        }
        else hr.result=delivered==1?H_SENT:H_PARTIAL;
        if(owner==0&&phase<H_PHASES){history_add(history_buckets+phase,hr);tr.key=hr;tr.end_ms=session_ms();timeline_add(&session_timeline,tr);}
        shutdown(client,HALFCLOSE);
        cleanup_sock(&client);
        if(alert)break;
    }
    return 0;
}
static int start_listener(void){
    listener=socket(2,1,6);
    if(listener==BADSOCK)return 0;
    Address a;
    address_init(&a);
    a.port=(U16)0x7d21;
    U32 one=1;
    return exclusive(listener)&&bind(listener,&a,sizeof(a))==0&&listen(listener,4)==0&&ioctlsocket(listener,0x8004667eu,&one)==0;
}
static int preflight_processes(const U16*title){
    for(;;){
        int ok=snapshots();
        if(ok&&!pid_count)return 1;
        pos=0;
        msg[0]=0;
        if(!ok){add(W("Ошибка получения списка процессов. Код Windows (десятичный): "));
            num(snapshot_error);
        }
        else{
            add(W("Найдены работающие фоновые процессы: "));
            num(pid_count);
            for(U32 i=0;i<pid_count&&i<10;i++){
                add(W("\r\n"));
                add(process_names[i]);
                add(W(" — PID "));
                num(pids[i]);
            }
            if(pid_count>10)add(W("\r\n... остальные не показаны"));
            add(W("\r\n\r\nЗакрытие окна Battle.net не всегда завершает Agent.exe. Если это обновление, дождитесь окончания. Ctrl+Shift+Esc → Подробности: найдите точно указанный PID. Не завершайте неизвестный Agent.exe."));
        }
        add(W("\r\n\r\nGuard ничего не завершает автоматически. Повторить проверку?"));
        if(MessageBoxW(0,msg,title,0x105)!=4)return 0;
    }
}
static int ui_session_active(void){return live_active();}
static int ui_session_closed(void){return game_closed();}
static void ui_mark_error(void){error_mark_ms=session_ms();error_marked=1;}
static void checked_report(void){
    const U16*names[]={W("не определён"),W("PNG"),W("TGA"),W("DDS"),W("JPEG")};
    add(W("\r\n\r\nДиагностика превью (метаданные; тела не сохраняются):"));
    for(U32 i=0;i<checked_attempts&&i<CP_MAX;i++){
        CPInfo*d=&checked_diag[i];
        add(W("\r\n#"));num(i+1);add(W(" / байт "));num(checked_diag_size[i]);add(W(" / "));add(names[d->kind<=4?d->kind:0]);add(W(" / W x H "));num(d->w);add(W(" x "));num(d->h);
        add(W(" / NP "));num(checked_diag_result[i]);
        if(d->kind==CP_DDS){
            add(W(" / DDS осн./legacy: "));num(d->reason);add(W("/"));if(d->legacy)num(d->secondary);else add(W("-"));
            add(W(" / flags/FourCC/pitch/mips/caps: "));num(d->flags);add(W("/"));num(d->fourcc);add(W("/"));num(d->pitch);add(W("/"));num(d->mips);add(W("/"));num(d->caps);
        }else if(d->kind==CP_PNG){add(W(" / PNG базовый/raster/ICC: "));num(d->reason);add(W("/"));num(d->secondary);add(W("/"));num(d->icc);}
        else if(d->kind==CP_TGA){add(W(" / TGA базовый/shadow/тип/bpp/descriptor: "));num(d->reason);add(W("/"));num(d->secondary);add(W("/"));num(d->flags);add(W("/"));num(d->pitch);add(W("/"));num(d->caps);}
    }
    add(W("\r\nDDS: 0 OK, 1 header, 2 flags, 3 dimensions, 4 FourCC, 5 reserved, 6 mips, 7 length."));
}
static void history_report(void){
    const U16 *routes[]={W("EU CDN"),W("иной depot"),W("Blizzard"),W("иной"),W("origin"),W("неизвестно")};
    const U16 *methods[]={W("GET"),W("HEAD"),W("CONNECT"),W("прочее")};
    const U16 *results[]={W("403"),W("выдан"),W("частично"),W("ошибка"),W("404 (локально)")};
    HistoryBucket *b=history_buckets;
    add(W("\r\n\r\nЗапросы SC2 за весь сеанс: "));num(b->total);
    add(W("; вне таблицы: "));num(b->overflow);
    for(U32 i=0;i<b->used;i++){
        HistoryRow *r=b->rows+i;
        add(W("\r\n"));add(routes[r->route]);add(W(" / "));add(methods[r->method]);add(W(" / "));
        if(r->ext==0)add(W("нет/прочее"));
        else if(r->ext==1)add(W(".wows"));
        else {U32 x=r->ext-2;U16 ext[]={'.','s','2',(U16)('a'+x/26),(U16)('a'+x%26),0};add(ext);}
        add(W(" / "));add(results[r->result]);add(W(" / "));num(r->count);
    }

    add(W("\r\n\r\nХронология SC2 (мс от старта worker; только прокси):"));
    if(error_marked){add(W("\r\nОтметка ошибки пользователя: "));num(error_mark_ms);}
    else add(W("\r\nОтметки ошибки нет."));
    add(W("\r\nЗаписей: "));num(timeline_count(&session_timeline));add(W("; старых вытеснено: "));num(timeline_dropped(&session_timeline));
    add(W("\r\nНачало-конец / хост / метод / тип / ответ / QC / NP / HTTP-стадия / принято-передано"));
    for(U32 i=0;i<timeline_count(&session_timeline);i++){
        const TimelineRow*t=timeline_at(&session_timeline,i);
        const HistoryRow*r=&t->key;
        add(W("\r\n"));num(t->start_ms);add(W("-"));num(t->end_ms);
        add(W(" / "));add(routes[r->route]);add(W(" / "));add(methods[r->method]);add(W(" / "));
        if(r->ext==0)add(W("прочее"));
        else if(r->ext==1)add(W(".wows"));
        else {U32 x=r->ext-2;U16 ext[]={'.','s','2',(U16)('a'+x/26),(U16)('a'+x%26),0};add(ext);}
        add(W(" / "));add(results[r->result]);add(W(" / "));
        if(t->parse==TL_NO_PARSE)add(W("-"));else num(t->parse);
        add(W(" / "));num(t->decision);add(W(" / "));num(t->http);add(W("-"));num(t->stage);
        add(W(" / "));num(t->received);add(W("-"));num(t->sent);
    }
    add(W("\r\nQC: 0 строгий запрос, 1 строка, 2 метод, 3 origin, 4 target, 5 hex, 6 тип, 7 Host, 8 Connection, 9 заголовок, 10 дубль, 11 конец."));
    add(W("\r\nNP: 0 решение не применено, 1 OK, 2 тип, 3 загрузка, 4 хеш, 5 IOC, 6 AMSI, 7 исп. сигнатура, 8 стоп, 9 лимит, 10 MIME, 11 картинка."));
    add(W("\r\nПолучение send() не доказывает чтение или декодирование игрой. Прямые заблокированные WFP попытки в этой таблице не видны."));
}
static void isolated_mode(const U16*title){
    if(!preflight_processes(title))return;
    if(!np_selftest()||!np_win_selftest()){MessageBoxW(0,W("Самотест No Previews не пройден. Запуск отменён."),title,0x10);return;}
    shadow_suite();rp_selftest();
    int scanner_ready=start_amsi()&&scan_amsi(png_fixture,sizeof(png_fixture));
    stop_amsi();
    if(shadow_fail||rp_self_bad||!dds_profile_selftest()||!scanner_ready||(checked_enabled&&!cp_win_selftest())){
        MessageBoxW(0,W("Самотест форматов или AMSI не пройден. Запуск отменён."),title,0x10);return;
    }
    const U16*app=W("C:\\Program Files (x86)\\Battle.net\\Battle.net Launcher.exe");
    const U16*dir=W("C:\\Program Files (x86)\\Battle.net");
    U32 attr=GetFileAttributesW(app);
    if(attr==0xffffffffu||(attr&16)){MessageBoxW(0,W("Battle.net Launcher.exe не найден по стандартному пути. Ничего не запущено."),title,0x10);
        return;
    }
    if(!SetEnvironmentVariableW(W("http_proxy"),W("http://127.0.0.1:8573"))||(!SetEnvironmentVariableW(W("NO_PROXY"),0)&&GetLastError()!=203)){MessageBoxW(0,W("Не удалось настроить окружение процесса."),title,0x10);
        return;
    }
    if(!net_start()){MessageBoxW(0,W("Ошибка Winsock."),title,0x10);
        return;
    }
    stop_event=CreateEventW(0,1,0,0);
    HANDLE t=0,s=0;
    int wfp_started=0,rollback=0,session_interrupted=0,launcher_started=0;
    U32 elapsed_ms=0;
    if(!stop_event||!start_listener()){MessageBoxW(0,W("Локальный порт недоступен. Battle.net не запущен."),title,0x10);
        goto done;
    }
    if(!cache_watch_start()){MessageBoxW(0,W("Не удалось включить монитор кеша. Игра не запущена."),title,0x10);goto done;}
    if(!cache_launch_gate(title)||!preflight_processes(title))goto done;
    if(WaitForSingleObject(stop_event,0)!=258){MessageBoxW(0,W("Монитор кеша остановился до запуска. Battle.net не запущен."),title,0x10);goto done;}
    if(!cache_watch_roots_covered()){MessageBoxW(0,W("Набор каталогов изменился после включения монитора. Запуск отменён."),title,0x10);goto done;}
    if(!start_wfp()){MessageBoxW(0,W("Фильтры не подтверждены. Запуск Battle.net отменён. Запускайте Guard обычным пользователем; UAC — только для вспомогательного процесса."),title,0x10);
        goto done;
    }
    wfp_started=1;
    session_epoch=GetTickCount64();
    t=CreateThread(0,0,worker,0,0,0);
    s=CreateThread(0,0,sample_worker,0,0,0);
    if(!t||!s){MessageBoxW(0,W("Не удалось запустить диагностику. Battle.net не запущен."),title,0x10);
        goto done;
    }
    static Startup st;
    static ProcInfo pi;
    st.cb=sizeof(st);
    if(!live_active()){MessageBoxW(0,W("WFP завершился до запуска. Игра не запущена."),title,0x10);
        goto done;
    }
    __atomic_store_n(&np_watch_preview,1,__ATOMIC_RELEASE);
    if(!CreateProcessW(app,0,0,0,0,0,0,dir,&st,&pi)){MessageBoxW(0,W("Не удалось запустить Battle.net."),title,0x10);
        goto done;
    }
    launcher_started=1;
    CloseHandle(pi.thread);
    CloseHandle(pi.process);
    if(ui_open(2,0)<0)MessageBoxW(0,W("Не удалось открыть окно сеанса. Закройте SC2 и Battle.net; затем нажмите OK."),title,0x10);
    while(!game_closed()){
        MessageBoxW(0,W("SC2 ещё запущен или не удалось проверить процессы. Закройте SC2 и Battle.net, затем нажмите OK. Фильтры не снимаются по этой кнопке."),title,0x10);
    }
    session_interrupted=!live_active();
    done:
    elapsed_ms=session_ms();
    if(stop_event)SetEvent(stop_event);
    cache_watch_stop();
    if(t){if(WaitForSingleObject(t,45000)!=0)ExitProcess(2);
        CloseHandle(t);
    }
    if(s){if(WaitForSingleObject(s,5000)!=0)ExitProcess(2);
        CloseHandle(s);
    }
    cleanup_sock(&listener);
    if(stop_event)CloseHandle(stop_event);
    net_stop();
    if(wfp_started){rollback=stop_wfp();
        if(!rollback)MessageBoxW(0,W("Откат WFP не подтверждён или helper завершился с ошибкой. Закройте SC2, перезагрузите тестовый ПК."),title,0x10);
    }
    if(t&&s){
        cache_postflight();
        pos=0;msg[0]=0;
        add(W("TheSep Guard v0.47.2 Alpha\r\n"));
        add(checked_enabled?W("Checked Previews — отчёт сеанса"):W("No Previews — отчёт сеанса"));
        add(W("\r\nСостояние до завершения: "));add(!launcher_started?W("Battle.net не запущен"):session_interrupted?W("прокси или WFP остановился до завершения"):W("завершено пользователем"));
        add(W("\r\nДлительность сеанса (мс, до начала завершения): "));num(elapsed_ms);
        add(W("\r\nWFP старт / откат: "));num(wfp_started?session_filter_count(checked_enabled):0);add(W(" / "));num(rollback?session_filter_count(checked_enabled):0);
        add(W("; код / потеря helper: "));num(wfp_result);add(W(" / "));num(filter_lost);
        add(W("\r\nПуть SC2 OK / другой / неизвестно: "));num(path_ok);add(W(" / "));num(path_bad);add(W(" / "));num(path_unknown);
        add(W("\r\nПодтверждённо завершившийся PID / ошибка Win32 / стадия / PID: "));num(path_gone);add(W(" / "));num(path_error);add(W(" / "));num(path_stage);add(W(" / "));num(path_pid);
        const U16*stops[]={W("нет"),W("helper"),W("другой путь SC2"),W("неизвестный путь SC2"),W("снимок процессов"),W("TCP вне политики"),W("ошибка прокси"),W("неполная выдача"),W("IOC/AMSI/сигнатура"),W("монитор кеша")};
        add(W("\r\nПервичная причина остановки: "));add(stops[stop_reason<=STOP_CACHE?stop_reason:0]);if(stop_reason){add(W("; мс от worker: "));num(stop_ms);}
        add(W("\r\nПрокси запросов / 403 / локальных 404 / ошибок: "));num(received_count);add(W(" / "));num(replies);add(W(" / "));num(missing_replies);add(W(" / "));num(probe_errors);
        add(W("\r\nСамотест отказа до CDN: OK"));
        if(checked_enabled)add(W("; самотест Checked: OK"));
        add(W("\r\nПревью отклонено без CDN: "));num(np_blocked_preview);
        add(W("; иных отказов до загрузки: "));num(np_other);
        if(checked_enabled){add(W("\r\nПревью: попыток / формат отказ или не проверен / PNG / TGA / DDS: "));num(checked_attempts);for(U32 k=0;k<CP_FORMATS;k++){add(W(" / "));num(checked_formats[k]);}
            add(W("\r\nПревью: зарегистрировано проверенных ID / наблюдений кеша с совпавшим хешем: "));num(checked_ledger.count);add(W(" / "));num(checked_cache_verified);}
        const U16*kind_names[]={W("прочее"),W(".s2mv"),W(".s2gs"),W(".s2ma"),W(".s2mh"),W(".s2ml"),W(".s2md")};
        add(W("\r\nРесурс: запросы / полные отправки"));
        for(U32 k=NP_PREVIEW;k<NP_KINDS;k++){add(W("\r\n"));add(kind_names[k]);add(W(": "));num(np_requested[k]);add(W(" / "));num(np_sent[k]);}
        add(W("\r\nЛимиты за сеанс (превью / CDN / байт): "));num(checked_attempts);add(W("/"));num(CP_MAX);add(W(" / "));num(np_attempts);add(W("/64 / "));num(np_received);add(W("/"));num(NP_TOTAL_CAP);
        add(W("\r\nCDN попыток / байт принято / байт тела send(): "));num(np_attempts);add(W(" / "));num(np_received);add(W(" / "));num(np_sent_body);
        add(W("\r\nНеполных отправок: "));num(np_partial);
        add(W("\r\nОтказы (загрузка / хеш / IOC / AMSI / исп. сигнатура / стоп / лимит / MIME / картинка или профиль превью): "));
        for(U32 k=NP_UPSTREAM;k<NP_RESULTS;k++){if(k>NP_UPSTREAM)add(W(" / "));num(np_reasons[k]);}
        add(W("\r\nПоследний HTTP / стадия: "));num(np_last_http);add(W(" / "));num(np_last_stage);
        U32 offpolicy=0;for(U32 p=1;p<65536;p++)if(p!=1119)offpolicy+=sc2_ports[p];
        add(W("\r\nНаблюдения TCP SC2 вне 1119 / EST вне политики (стоп): "));num(offpolicy);add(W(" / "));num(offpolicy_est_stop);
        add(W("\r\nRanked 3724: режим / TCP наблюдения в /24 / EST / прочие IP: "));add(checked_enabled?W("24.105.57.0/24"):W("запрет"));add(W(" / "));num(rank_tcp_seen);add(W(" / "));num(rank_tcp_est);add(W(" / "));num(rank_tcp_unpinned);
        add(W("\r\nПревью в кеше до / после: "));num(cache_preview_before);add(W(" / "));if(cache_preview_post_valid)num(cache_preview_after);else add(W("нет данных"));
        add(W("; событий записи: "));num(cache_preview_changed);
        cache_postflight_report();
        cache_watch_report();
        add(W("\r\nСовместимость игры автоматически не проверяется. Внутренние форматы не валидируются. Наблюдение не доказывает отсутствие обхода."));
        if(checked_enabled)checked_report();
        add(W("\r\n\r\nWFP: события блокировки SC2 (только существующий журнал Windows, после выхода): "));
        const U16*dropstate[]={W("нет данных"),W("прочитан"),W("сбор отключён"),W("ошибка"),W("лимит")};
        add(dropstate[drop_report.status<=DROP_LIMIT?drop_report.status:0]);add(W("; код "));num(drop_report.error);
        add(W("; просмотрено / совпало / вне таблицы: "));num(drop_report.scanned);add(W(" / "));num(drop_report.matched);add(W(" / "));num(drop_report.overflow);
        for(U32 j=0;j<drop_report.used&&j<DROP_ROWS;j++){DropRow*r=drop_report.rows+j;add(W("\r\nПротокол/порт/наш фильтр/число/мс от WFP установки (первый-последний): "));num(r->proto);add(W("/"));num(r->port);add(W("/"));num(r->own);add(W("/"));num(r->count);add(W("/"));num(r->first);add(W("-"));num(r->last);}
        add(W("\r\n0 событий не доказывает отсутствие блокировок; сбор не включается автоматически. Время WFP отсчитывается от установки фильтров, а не от worker."));
        RankSummary*rank=&drop_report.ranked;
        add(W("\r\n\r\nRanked 3724 — адреса назначения заблокированных соединений (только наш фильтр): "));
        add(dropstate[rank->status<=DROP_LIMIT?rank->status:0]);add(W("; код "));num(rank->error);
        add(W("\r\nПросмотрено / совпало / непубличный / без адреса / вне таблицы: "));num(rank->scanned);add(W(" / "));num(rank->matched);add(W(" / "));num(rank->not_external);add(W(" / "));num(rank->missing);add(W(" / "));num(rank->overflow);
        for(U32 j=0;j<rank->used&&j<RANK_ROWS;j++){
            RankRow*r=rank->rows+j;add(W("\r\n"));add(r->proto==6?W("TCP "):W("UDP "));
            if(r->family==4){for(int n=24;n>=0;n-=8){num((r->addr[0]>>n)&255);if(n)add(W("."));}}
            else if(r->family==6){const U8*b=(const U8*)r->addr;for(U32 n=0;n<16;n+=2){U32 v=((U32)b[n]<<8)|b[n+1];for(int k=12;k>=0;k-=4){U32 h=(v>>k)&15;U16 a[]={(U16)(h<10?'0'+h:'a'+h-10),0};add(a);}if(n<14)add(W(":"));}}
            else add(W("?"));
            add(W(" / событий "));num(r->count);add(W(" / мс "));num(r->first);add(W("-"));num(r->last);
        }
        add(W("\r\nАдреса не являются подтверждённым списком серверов. Исключение Checked только для 24.105.57.0/24:3724 TCP/UDP. Локальные адреса и тела не записываются."));

        history_report();
        if(ui_open(3,msg)<0)MessageBoxW(0,msg,title,0x40);
        wipe(&captured,sizeof(captured));
    }
}
