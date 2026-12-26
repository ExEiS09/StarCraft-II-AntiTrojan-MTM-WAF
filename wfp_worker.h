#include "wfp.h"
#include "strict_policy.h"
#include "ranked_policy.h"
#define TITLE W("TheSep Guard v0.47.2 — WFP")
extern U32 GetModuleFileNameW(HANDLE,U16*,U32);
static U32 err;
/* Set only while installing a strict policy; zero otherwise. */
static const U16 *install_stage;
static U32 install_index,install_total,installAbort,installClose;
static void hex(U32 v){add(W("0x"));
    for(int i=28;i>=0;i-=4){U32 d=(v>>i)&15;
        U16 a[]={(U16)(d<10?'0'+d:'A'+d-10),0};
        add(a);
    }}
static U32 diag_mask,diag_flags,diag_action,diag_count,diag_layer,diag_port,diag_port_type,diag_proto,diag_proto_type,diag_blob_expected,diag_blob_actual,diag_app_type,diag_cleanup,diag_close_rc;
static int remove_verify(HANDLE h,U64 *ids,U32 count);
static void diagnose(const Filter*f,Blob*b,U32 family,U32 mask){
    diag_mask=mask;
    diag_layer=family;
    diag_blob_expected=b->size;
    if(!f)return;
    diag_flags=f->flags;
    diag_action=f->action.type;
    diag_count=f->count;
    if(f->count!=3||!f->cond)return;
    for(U32 i=0;i<3;i++){const Condition*c=&f->cond[i];
        if(eq(&c->key,&remoteport,16)){diag_port_type=c->value.type;
            if(c->value.type==UINT16_TYPE)diag_port=c->value.v.u16;
        }
        if(eq(&c->key,&protocol,16)){diag_proto_type=c->value.type;
            if(c->value.type==UINT8_TYPE)diag_proto=c->value.v.u8;
        }
        if(eq(&c->key,&appid,16)){diag_app_type=c->value.type;
            if(c->value.type==BLOB_TYPE&&c->value.v.blob)diag_blob_actual=c->value.v.blob->size;
        }
    }
}
static void wfp_fail(const U16*s){pos=0;
    add(s);
    add(W("\r\nКод: "));
    hex(err);
    if(install_stage){
        add(W("\r\nСтадия WFP: "));add(install_stage);
        if(install_index){add(W("\r\nПравило: "));num(install_index);add(W(" / "));num(install_total);}
        add(W("\r\nAbort / Close: "));hex(installAbort);add(W(" / "));hex(installClose);
    }
    if(diag_mask){add(W("\r\nМаска несовпадения: "));
        hex(diag_mask);
        add(W("\r\nСемейство: "));
        add(diag_layer==4?W("IPv4"):W("IPv6"));
        add(W("\r\nFlags / action / count: "));
        hex(diag_flags);
        add(W(" / "));
        hex(diag_action);
        add(W(" / "));
        hex(diag_count);
        add(W("\r\nPort (type/value): "));
        hex(diag_port_type);
        add(W(" / "));
        hex(diag_port);
        add(W("\r\nProtocol (type/value): "));
        hex(diag_proto_type);
        add(W(" / "));
        hex(diag_proto);
        add(W("\r\nAppID (type/expected size/actual): "));
        hex(diag_app_type);
        add(W(" / "));
        hex(diag_blob_expected);
        add(W(" / "));
        hex(diag_blob_actual);
        add(W("\r\nОткат: "));
        add(diag_cleanup==1?W("правила удалены"):W("не подтверждён"));
        if(diag_cleanup!=1){add(W(" / "));
            hex(diag_close_rc);
        }}
    add(W("\r\nТест остановлен. Не запускайте SC2."));
    MessageBoxW(0,msg,TITLE,0x10);
}
static int wfp_same(const U16*a,const U16*b){while(*a&&*b){U16 x=*a++,y=*b++;
        if(x>='A'&&x<='Z')x+=32;
        if(y>='A'&&y<='Z')y+=32;
        if(x!=y)return 0;
    }return *a==*b;
}
static int game_closed(void){
    HANDLE h=CreateToolhelp32Snapshot(2,0);
    if(h==(HANDLE)-1)return 0;
    ProcEntry e;
    e.size=sizeof(e);
    int ok=Process32FirstW(h,&e);
    if(!ok){CloseHandle(h);
        return 0;
    }
    do{if(wfp_same(e.name,W("SC2_x64.exe"))||wfp_same(e.name,W("SC2.exe"))){CloseHandle(h);
            return 0;
        }}while(Process32NextW(h,&e));
    U32 code=GetLastError();
    CloseHandle(h);
    return code==18;
}
static int install(const U16*path,const U16*ports,const U8*protos,U32 port_count,HANDLE*out,U64 *ids){
    HANDLE h=0;
    Blob*b=0;
    Session s;
    Sublayer sub;
    if(!ports||!protos||!ids||!port_count||port_count>4){err=87;
        return 0;
    }zero(&s,sizeof(s));
    for(U32 j=0;j<port_count;j++)if(protos[j]!=6&&protos[j]!=17){err=87;return 0;}
    zero(&sub,sizeof(sub));
    s.flags=DYNAMIC;
    s.timeout=5000;
    s.display.name=W("TheSep Guard dynamic test");
    if((err=FwpmEngineOpen0(0,10,0,&s,&h))!=0)return 0;
    if((err=FwpmGetAppIdFromFileName0(path,&b))!=0||!b||!b->size||!b->data)goto fail;
    if((err=FwpmTransactionBegin0(h,0))!=0)goto fail;
    sub.key=ownsub;
    sub.display.name=W("TheSep Guard temporary test");
    sub.weight=0x7000;
    if((err=FwpmSubLayerAdd0(h,&sub,0))!=0){FwpmTransactionAbort0(h);
        goto fail;
    }
    for(U32 j=0;j<port_count;j++){
        if((err=addone(h,&layer4,b,ports[j],protos[j],&ids[2*j]))!=0||(err=addone(h,&layer6,b,ports[j],protos[j],&ids[2*j+1]))!=0){
            FwpmTransactionAbort0(h);
            goto fail;
        }
    }
    if((err=FwpmTransactionCommit0(h))!=0){FwpmTransactionAbort0(h);
        goto fail;
    }
    for(U32 i=0;i<2*port_count;i++){Filter*f=0;
        err=FwpmFilterGetById0(h,ids[i],&f);
        U32 mask=err?0:mismatch_proto(f,(i&1)?&layer6:&layer4,b,ports[i/2],protos[i/2]);
        int ok=!err&&!mask;
        if(!ok&&mask)diagnose(f,b,(i&1)?6:4,mask);
        if(f)FwpmFreeMemory0((void**)&f);
        if(!ok){U32 original=err?err:0xE0010001;
            diag_cleanup=remove_verify(h,ids,2*port_count)?1:2;
            diag_close_rc=err;
            FwpmFreeMemory0((void**)&b);
            err=original;
            return 0;
        }}
    FwpmFreeMemory0((void**)&b);
    *out=h;
    return 1;
    fail:if(b)FwpmFreeMemory0((void**)&b);
    FwpmEngineClose0(h);
    return 0;
}
static int remove_verify(HANDLE h,U64 *ids,U32 count){
    if((err=FwpmEngineClose0(h))!=0)return 0;
    HANDLE r=0;
    if((err=FwpmEngineOpen0(0,10,0,0,&r))!=0)return 0;
    int ok=1;
    for(U32 i=0;i<count;i++){Filter*f=0;
        U32 code=FwpmFilterGetById0(r,ids[i],&f);
        if(code!=NOT_FOUND){ok=0;
            err=code?code:0xE0010002;
        }if(f)FwpmFreeMemory0((void**)&f);
    }
    U32 rc=FwpmEngineClose0(r);
    if(rc){err=rc;
        ok=0;
    }return ok;
}
static int install_strict(const U16*path,U16 direct,U16 local,U32 profile,HANDLE*out,U64 *ids){
    HANDLE h=0;Blob*b=0;Session session;Sublayer sub;
    U32 rules[4],count=profile==PROFILE_RANKED?RANK_FILTER_COUNT:profile_rules(profile,rules)*2;
    install_stage=W("параметры");install_index=0;install_total=count;installAbort=installClose=0;
    if(profile==PROFILE_RANKED&&(direct!=1119||local!=8573)){err=87;return 0;}
    if(!direct||!local||direct==local||!count){err=87;return 0;}
    zero(&session,sizeof(session));zero(&sub,sizeof(sub));
    session.flags=DYNAMIC;session.timeout=5000;session.display.name=W("TheSep Guard strict test");
    install_stage=W("EngineOpen");
    if((err=FwpmEngineOpen0(0,10,0,&session,&h)))return 0;
    install_stage=W("GetAppId");
    if((err=FwpmGetAppIdFromFileName0(path,&b))||!b||!b->size||!b->data)goto fail;
    install_stage=W("TransactionBegin");
    if((err=FwpmTransactionBegin0(h,0)))goto fail;
    sub.key=ownsub;sub.display.name=W("TheSep Guard strict test");sub.weight=0x7000;
    install_stage=W("SubLayerAdd");
    if((err=FwpmSubLayerAdd0(h,&sub,0)))goto abort;
    install_stage=W("FilterAdd");
    for(U32 i=0;i<count;i++){
        install_index=i+1;
        if((err=profile==PROFILE_RANKED?rank_add_filter(h,b,i,&ids[i]):strict_add(h,(i&1)?&layer6:&layer4,b,rules[i/2],direct,local,&ids[i])))goto abort;
    }
    install_stage=W("TransactionCommit");install_index=0;
    if((err=FwpmTransactionCommit0(h)))goto abort;
    install_stage=W("FilterReadback");
    for(U32 i=0;i<count;i++){
        install_index=i+1;
        Filter*f=0;
        err=FwpmFilterGetById0(h,ids[i],&f);
        int ok=!err&&(profile==PROFILE_RANKED?rank_readback(f,b,i):strict_readback(f,(i&1)?&layer6:&layer4,b,rules[i/2],direct,local));
        if(f)FwpmFreeMemory0((void**)&f);
        if(!ok){
            U32 original=err?err:0xE0010020u+i;
            diag_cleanup=remove_verify(h,ids,count)?1:2;
            FwpmFreeMemory0((void**)&b);err=original;return 0;
        }
    }
    FwpmFreeMemory0((void**)&b);*out=h;install_stage=0;install_index=0;return 1;
    abort:installAbort=FwpmTransactionAbort0(h);
    fail:if(b)FwpmFreeMemory0((void**)&b);
    installClose=FwpmEngineClose0(h);return 0;
}
static int wfp_attempt(const Address*a){Sock c=socket(2,1,6);
    if(c==BADSOCK)return -1;
    int rc=connect(c,a,sizeof(*a));
    int e=rc?WSAGetLastError():0;
    closesocket(c);
    return e;
}
static int strict_udp_probe(Sock receiver,const Address*to,int blocked){
    Sock client=socket(2,2,17);
    if(client==BADSOCK)return 0;
    int sent=-1,ec=0;
    if(connect(client,to,sizeof(*to))==0)sent=send(client,"G",1,0);
    if(sent!=1)ec=WSAGetLastError();
    closesocket(client);
    if(!blocked&&sent!=1)return 0;
    if(blocked&&sent!=1&&ec!=10013)return 0;
    char ch=0;
    int got=recv(receiver,&ch,1,0);
    if(!blocked)return got==1&&ch=='G';
    return got==-1&&WSAGetLastError()==10060;
}
static int wfp_selftest(void){
    static U8 wsa[512] __attribute__((aligned(8)));
    static U16 self[1024];
    U32 n=GetModuleFileNameW(0,self,1024);
    if(!n||n>=1024){err=GetLastError();
        return 0;
    }
    if((err=WSAStartup(0x202,wsa)))return 0;
    Sock sockets[2]={BADSOCK,BADSOCK},udp=BADSOCK;
    Address udp_address;
    Address addresses[2];
    U16 ports[2];
    U64 ids[4];
    HANDLE h=0;
    int ok=0;
    for(U32 i=0;i<2;i++){
        sockets[i]=socket(2,1,6);
        address_init(&addresses[i]);
        int len=sizeof(addresses[i]);
        if(sockets[i]==BADSOCK||bind(sockets[i],&addresses[i],sizeof(addresses[i]))||
        getsockname(sockets[i],&addresses[i],&len)||listen(sockets[i],8)){
            err=WSAGetLastError();
            goto finish;
        }
        if(wfp_attempt(&addresses[i])!=0){err=0xE0010010;
            goto finish;
        }
        ports[i]=(U16)((addresses[i].port>>8)|(addresses[i].port<<8));
    }
    if(ports[0]==ports[1]){err=0xE0010013;
        goto finish;
    }
    const U8 protocols[]={6,6};
    if(!install(self,ports,protocols,2,&h,ids))goto finish;
    int blocked0=wfp_attempt(&addresses[0]),blocked1=wfp_attempt(&addresses[1]);
    if(!remove_verify(h,ids,4))goto finish;
    if(blocked0!=10013||blocked1!=10013){err=0xE0010011;
        goto finish;
    }
    if(wfp_attempt(&addresses[0])!=0||wfp_attempt(&addresses[1])!=0){err=0xE0010012;
        goto finish;
    }
    udp=socket(2,2,17);address_init(&udp_address);int udp_len=sizeof(udp_address);
    if(udp==BADSOCK||!set_timeout(udp)||bind(udp,&udp_address,sizeof(udp_address))||
       getsockname(udp,&udp_address,&udp_len)||!strict_udp_probe(udp,&udp_address,0)){
        err=0xE001002Au;goto finish;
    }
    U64 strict_ids[STRICT_RULE_COUNT];
    if(!install_strict(self,ports[1],ports[0],PROFILE_STRICT,&h,strict_ids))goto finish;
    int allowed=wfp_attempt(&addresses[0]),denied=wfp_attempt(&addresses[1]);
    int udp_blocked=strict_udp_probe(udp,&udp_address,1);
    if(!remove_verify(h,strict_ids,STRICT_RULE_COUNT))goto finish;
    if(allowed||denied!=10013||!udp_blocked){err=0xE0010028;goto finish;}
    if(wfp_attempt(&addresses[0])||wfp_attempt(&addresses[1])){err=0xE0010029;goto finish;}
    if(!strict_udp_probe(udp,&udp_address,0)){err=0xE001002Bu;goto finish;}
    ok=1;
    finish:
    if(udp!=BADSOCK)closesocket(udp);
    for(U32 i=0;i<2;i++)if(sockets[i]!=BADSOCK)closesocket(sockets[i]);
    WSACleanup();
    return ok;
}
