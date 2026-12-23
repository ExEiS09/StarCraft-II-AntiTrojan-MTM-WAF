#include "route.h"
#include "request_meta.h"
#include "route_class.h"
#include "quarantine_candidate.h"
#include "quarantine_win.h"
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
static U32 path_ok,path_bad,path_unknown;
static U32 sc2_ports[65536],sc2_est[65536],sc2_loop[65536],udp_samples,udp_errors,udp_seen[3];
extern U32 GetExtendedUdpTable(void*,U32*,int,U32,int,U32);
static Sock listener=BADSOCK;
static U32 received_count,depot_count,strict_count,replies,probe_errors;
static U32 meta_count,meta_reasons[RQ_REASON_COUNT];
static Meta first_meta;
static Candidate captured;
static U32 captured_ok,captured_ioc;
static U32 candidate_counts[QC_END+1];
static U32 pids[512],groups[512],pid_count,process_samples,tcp_samples,tcp_errors,remote80,remote443,remote_other,local_proxy,sc2_samples;
static U32 tcp_buffer[262144];
static U32 snapshot_error;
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
                HANDLE proc=OpenProcess(0x1000,0,e.pid);
                U16 path[1024];U32 n=1024;
                if(!proc)path_unknown++;
                else {
                    if(!QueryFullProcessImageNameW(proc,0,path,&n)||n>=1024)path_unknown++;
                    else {path[n]=0;if(equal_i(path,game_path))path_ok++;else path_bad++;}
                    CloseHandle(proc);
                }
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
        if(g==0){sc2_ports[p]++;if(state==5)sc2_est[p]++;}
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
            SetEvent(stop_event);
            MessageBoxW(0,W("WFP-процесс остановился. Закройте игру и завершите диагностику. Не считайте её защищённой."),W("TheSep Guard"),0x10);
            break;
        }
        if(snapshots()){process_samples++;
            if(path_bad||path_unknown){SetEvent(stop_event);break;}
            tcp_sample(2);
            tcp_sample(23);
            udp_sample(2);udp_sample(23);
        }else tcp_errors++;
        if(WaitForSingleObject(stop_event,1000)!=258)break;
    }
    return 0;
}
static U32 sc2_route_classes[RC_COUNT],sc2_shapes[4];
static U32 live_extensions[4],live_reasons[9],live_attempts,live_allowed,live_send_error,live_bytes,live_denied,live_budget,live_last_http,live_last_stage,live_last_decision;
static int live_active(void){
    return WaitForSingleObject(stop_event,0)==258&&wfp_process&&WaitForSingleObject(wfp_process,0)==258;
}
static U32 worker(void*unused){
    (void)unused;
    while(WaitForSingleObject(stop_event,0)==258){
        Sock client=accept(listener,0,0);
        if(client==BADSOCK){if(WSAGetLastError()!=10035){probe_errors++;
                break;
            }Sleep(25);
            continue;
        }
        received_count++;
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
        if(owner==0){sc2_route_classes[route_class(req,n)]++;sc2_shapes[request_shape(req,n)]++;}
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
        U32 delivered=0;
        Candidate can={0};
        if(ok&&owner==0&&depot_route(req,n)){
            if(!candidate(req,n,&can))live_extensions[3]++;
            else if(is_preview(&can))live_extensions[0]++;
            else if(can.path[66]=='w')live_extensions[1]++;
            else live_extensions[2]++;
        }
        if(ok&&owner==0&&candidate(req,n,&can)&&is_preview(&can)){
            if(live_attempts>=8||!live_active())live_budget++;
            else{
                live_attempts++;
                quarantine_run(&can,&down,live_active);
                live_last_http=q_http;live_last_stage=q_stage;live_last_decision=q_decision;
                if(q_decision<9)live_reasons[q_decision]++;
                delivered=q_delivery;
                if(delivered==1){live_allowed++;live_bytes+=q_size;}
                else if(delivered==2)live_send_error++;
                else live_denied++;
            }
        }
        wipe(&can,sizeof(can));wipe(req,sizeof(req));
        if(!delivered){
            if(ok&&transmit_all(&down,deny_response,sizeof(deny_response)-1))replies++;
            else probe_errors++;
        }
        shutdown(client,HALFCLOSE);
        cleanup_sock(&client);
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
static void isolated_mode(const U16*title){
    if(MessageBoxW(0,W("Внешний TCP SC2 только 1119. UDP закрыт. Прокси проверяет только .s2mv; остальные запросы отклоняет. Другие процессы не ограничены.\r\n\r\nТолько изолированный ПК без личных аккаунтов и домашней сети. Проверяем до главного меню, без игротеки и матчей.\r\n\r\nСтартуем?"),title,0x134)!=6)return;
    if(!preflight_processes(title))return;
    shadow_suite();rp_selftest();
    int scanner_ready=start_amsi()&&scan_amsi(png_fixture,sizeof(png_fixture));
    stop_amsi();
    if(shadow_fail||rp_self_bad||!dds_profile_selftest()||!scanner_ready){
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
    int wfp_started=0,rollback=0;
    if(!stop_event||!start_listener()){MessageBoxW(0,W("Локальный порт недоступен. Battle.net не запущен."),title,0x10);
        goto done;
    }
    if(!cache_watch_start()){MessageBoxW(0,W("Не удалось включить монитор кеша. Игра не запущена."),title,0x10);goto done;}
    if(!cache_launch_gate(title)||!preflight_processes(title)||WaitForSingleObject(stop_event,0)!=258)goto done;
    if(!cache_watch_roots_covered()){MessageBoxW(0,W("Набор каталогов изменился после включения монитора. Запуск отменён."),title,0x10);goto done;}
    if(!start_wfp()){MessageBoxW(0,W("Фильтры не подтверждены. Запуск Battle.net отменён. Запускайте Guard обычным пользователем; UAC — только для вспомогательного процесса."),title,0x10);
        goto done;
    }
    wfp_started=1;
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
    if(!CreateProcessW(app,0,0,0,0,0,0,dir,&st,&pi)){MessageBoxW(0,W("Не удалось запустить Battle.net."),title,0x10);
        goto done;
    }
    CloseHandle(pi.thread);
    CloseHandle(pi.process);
    MessageBoxW(0,W("Опа, фильтры и монитор кеша на месте. Внешний TCP SC2 только 1119.\r\n\r\nЗапусти SC2 только до главного меню. Если не пустит — тоже результат. Закрой игру и лаунчер, потом жми OK. Игротеку и матчи не открывай. Другие процессы не заблокированы. Лимит 15 минут."),title,0x40);
    while(WaitForSingleObject(wfp_process,0)==258&&!game_closed()){
        if(MessageBoxW(0,W("SC2 ещё запущен или не удалось проверить процессы. Закройте игру перед снятием WFP. Повторить проверку? Нет — завершить эксперимент и удалить фильтры даже при открытой игре."),title,0x124)!=6)break;
    }
    done:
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
        add(W("Ну-с, preflight"));
        add(W("\r\nWFP старт / откат: "));
        if(wfp_started){num(profile_filters(PROFILE_LOCAL));add(W("/"));num(profile_filters(PROFILE_LOCAL));}else add(W("ошибка"));
        add(W(" / "));
        if(rollback){num(profile_filters(PROFILE_LOCAL));add(W("/"));num(profile_filters(PROFILE_LOCAL));}else add(W("ошибка"));
        add(W("; код: "));num(wfp_result);add(W("; потеря helper: "));num(filter_lost);
        add(W("\r\nПуть SC2 (совпадает / другой / неизвестно): "));
        num(path_ok);add(W(" / "));num(path_bad);add(W(" / "));num(path_unknown);
        add(W("\r\nПрокси запросов / 403 / ошибок: "));
        num(received_count);add(W(" / "));num(replies);add(W(" / "));num(probe_errors);
        add(W("\r\nПрокси SC2 / лаунчер / Agent / неизвестно: "));
        for(U32 j=0;j<4;j++){if(j)add(W(" / "));num(peer_group[j]);}
        add(W("\r\nEU CDN (SC2 / лаунчер / Agent / неизвестно): "));
        for(U32 j=0;j<4;j++){if(j)add(W(" / "));num(depot_peer[j]);}
        if(meta_count){
            add(W("\r\nПервый ресурс: "));
            add(first_meta.suffix_safe[0]?first_meta.suffix_safe:W("другое"));
            add(W("; 64-hex: "));add(first_meta.hexlen==64?W("да"):W("нет"));
        }
        add(W("\r\nTCP снимков / ошибок: "));num(tcp_samples);add(W(" / "));num(tcp_errors);
        add(W("\r\nTCP 80 / 443 / прочие (ESTABLISHED в скобках):"));
        const U16*names[]={W("SC2"),W("Лаунчер/Switcher"),W("Agent")};
        for(U32 g=0;g<3;g++){
            add(W("\r\n"));add(names[g]);add(W(": "));
            for(U32 k=0;k<3;k++){
                if(k){add(W(" / "));}num(bygroup[g][k]);add(W(" ("));num(established[g][k]);add(W(")"));
            }
        }
        U32 offpolicy=0;
        for(U32 p=1;p<65536;p++)if(p!=1119)offpolicy+=sc2_ports[p];
        add(W("\r\nПрямых TCP вне 1119 (наблюдения): "));num(offpolicy);
        add(W("\r\nПрямые TCP-порты SC2 (набл. / EST):"));
        U32 shown=0,total=0;
        for(U32 p=1;p<65536;p++)if(sc2_ports[p]){
            total++;
            if(shown<12){add(W("\r\n"));num(p);add(W(": "));num(sc2_ports[p]);add(W(" / "));num(sc2_est[p]);shown++;}
        }
        if(!total)add(W(" нет"));
        if(total>shown){add(W("\r\nОстальных портов: "));num(total-shown);}
        add(W("\r\nLoopback TCP SC2 (порт: наблюдения): "));
        U32 loopshown=0,looptotal=0;
        for(U32 p=1;p<65536;p++)if(sc2_loop[p]){
            if(loopshown<8){if(loopshown)add(W(", "));num(p);add(W(":"));num(sc2_loop[p]);loopshown++;}
            looptotal++;
        }
        if(!looptotal)add(W("нет"));
        if(looptotal>loopshown){add(W("; других: "));num(looptotal-loopshown);}
        add(W("\r\nUDP снимков / ошибок: "));num(udp_samples);add(W(" / "));num(udp_errors);
        add(W("\r\nUDP локальные сокеты SC2 / лаунчер / Agent: "));
        for(U32 j=0;j<3;j++){if(j)add(W(" / "));num(udp_seen[j]);}
        add(W("\r\nХосты SC2 (EU CDN / иной depot / Blizzard / чужой / origin / неизвестно): "));
        for(U32 i=0;i<RC_COUNT;i++){if(i)add(W(" / "));num(sc2_route_classes[i]);}
        add(W("\r\nМетоды SC2 (GET / HEAD / CONNECT / прочее): "));
        for(U32 i=0;i<4;i++){if(i)add(W(" / "));num(sc2_shapes[i]);}
        cache_watch_report();
        cache_postflight_report();
        add(W("\r\nCDN SC2 (.s2mv / .wows / другой / запрос отклонён): "));
        for(U32 i=0;i<4;i++){if(i)add(W(" / "));num(live_extensions[i]);}
        add(W("\r\nPreflight CDN (попытки / выдано / отказ / ошибка передачи): "));
        num(live_attempts);add(W(" / "));num(live_allowed);add(W(" / "));num(live_denied);add(W(" / "));num(live_send_error);
        add(W("\r\nПолностью передано байт: "));num(live_bytes);
        add(W("; лимит/стоп: "));num(live_budget);
        if(live_attempts){add(W("\r\nПоследний HTTP / стадия / вердикт: "));num(live_last_http);add(W(" / "));num(live_last_stage);add(W(" / "));const U16*verdicts[]={W("нет"),W("допущен"),W("тип ресурса"),W("загрузка не завершена"),W("хеш не совпал"),W("IOC"),W("AMSI"),W("формат не допущен"),W("остановка/таймаут")};add(verdicts[live_last_decision]);}
        add(W("\r\nПричины отказов (загрузка / хеш / IOC / AMSI / формат / стоп): "));
        for(U32 i=3;i<=8;i++){if(i>3)add(W(" / "));num(live_reasons[i]);}
        add(W("\r\nTCP — снимки, UDP — локальные сокеты. Только .s2mv, остальные маршруты не проверены."));
        if(path_bad||path_unknown||!path_ok)add(W("\r\nПуть SC2 не подтверждён полностью."));
        MessageBoxW(0,msg,title,0x40);
        if(captured_ok&&!is_preview(&captured))MessageBoxW(0,W("Первый ресурс не .s2mv: отклонён. Для .wows используйте локальный аудит кеша. Неизвестный ресурс повторно не скачиваем."),title,0x40);
        wipe(&captured,sizeof(captured));
    }
}
