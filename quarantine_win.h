#include "profile.h"
#include "shadow_tga.h"
#include "raster_probe.h"
#include "dds_profile.h"
#include "icc_probe.h"
#include "live_policy.h"
static enum RasterResult q_raster;
static U32 q_raster_bytes,q_icc,raster_enabled;
static enum Shadow q_shadow;
static Profile q_profile;
static U8 quarantine_bytes[CAP];
static U32 q_stage,q_error,q_http,q_size,q_hash,q_amsi,q_magic,q_ioc,q_structure;
static void wipe(void*p,U32 n){volatile U8*b=p;
    while(n--)*b++=0;
}
static U32 q_delivery,q_decision;
static int quarantine_run(const Candidate*r,Channel*down,int(*active)(void)){
    HANDLE s=0,c=0,q=0;
    int ok=0;
    U32 n=0,got=0,bytes=4,disable=15,index=0;
    U64 deadline=GetTickCount64()+20000;
    q_profile=(Profile){0};
    q_shadow=SH_NOT_RUN;
    q_raster=R_UNTESTED;
    q_raster_bytes=q_icc=0;
    q_delivery=0;q_decision=LIVE_DENY_INCOMPLETE;
    q_stage=1;
    q_error=q_http=q_size=q_hash=q_amsi=q_magic=q_ioc=q_structure=0;
    if(ioc_digest(r->digest)){q_ioc=1;q_decision=LIVE_DENY_IOC;
        return 0;
    }
    if(!start_amsi()||!scan_amsi(png_fixture,sizeof(png_fixture))){q_stage=2;
        goto done;
    }
    q_stage=3;
    s=WinHttpOpen(W("TheSep Guard diagnostic"),1,0,0,0);
    if(!s||!WinHttpSetTimeouts(s,3000,3000,3000,3000))goto done;
    q_stage=4;
    c=WinHttpConnect(s,W("eu-s2-depot.classic.blizzard.com"),443,0);
    if(!c)goto done;
    q_stage=5;
    q=WinHttpOpenRequest(c,W("GET"),r->path,0,0,0,0x00800000);
    if(!q||!WinHttpSetOption(q,63,&disable,4))goto done;
    q_stage=6;
    if(!WinHttpSendRequest(q,W("Accept-Encoding: identity\r\n"),(U32)-1,0,0,0,0)||!WinHttpReceiveResponse(q,0))goto done;
    q_stage=7;
    if(!WinHttpQueryHeaders(q,19|0x20000000u,0,&q_http,&bytes,0)||q_http!=200)goto done;
    q_stage=8;
    U16 lenstr[32]={0};
    bytes=sizeof(lenstr);
    if(!WinHttpQueryHeaders(q,65535,W("Content-Length"),lenstr,&bytes,&index)||!content_length(lenstr,CAP,&n))goto done;
    if(!no_header(q,W("Content-Encoding"))||!no_header(q,W("Transfer-Encoding"))||!no_header(q,W("Content-Range")))goto done;
    bytes=sizeof(lenstr);
    if(WinHttpQueryHeaders(q,65535,W("Content-Length"),lenstr,&bytes,&index)||GetLastError()!=12150)goto done;
    q_stage=9;
    while(q_size<n){if(GetTickCount64()>deadline)goto done;
        U32 want=n-q_size;
        if(want>16384)want=16384;
        got=0;
        if(!WinHttpReadData(q,quarantine_bytes+q_size,want,&got)||!got||got>want)goto done;
        q_size+=got;
    }
    {U8 extra;
        got=0;
        if(GetTickCount64()>deadline||!WinHttpReadData(q,&extra,1,&got)||got)goto done;
    }
    q_stage=10;
    U8 digest[32];
    if(!hash(quarantine_bytes,q_size,digest))goto done;
    q_hash=bytes_eq(r->digest,digest,32)?1:2;
    q_ioc=ioc_digest(digest)?1:0;
    wipe(digest,32);
    q_magic=(q_size>=2&&quarantine_bytes[0]=='M'&&quarantine_bytes[1]=='Z')?1:(q_size>=4&&quarantine_bytes[0]==0x7f&&quarantine_bytes[1]=='E'&&quarantine_bytes[2]=='L'&&quarantine_bytes[3]=='F')?2:(q_size>=4&&bytes_eq(quarantine_bytes,(const U8*)"MSCF",4))?3:(q_size>=4&&bytes_eq(quarantine_bytes,(const U8*)"MPQ\x1a",4))?4:(q_size>=4&&quarantine_bytes[0]==137&&quarantine_bytes[1]=='P'&&quarantine_bytes[2]=='N'&&quarantine_bytes[3]=='G')?5:(q_size>=4&&bytes_eq(quarantine_bytes,(const U8*)"DDS ",4))?6:7;
    if(q_magic==6)q_structure=dds_profile_check(quarantine_bytes,q_size)==DDS_OK?ALLOW:DENY_UNSUPPORTED;
    else if(q_magic==5)q_structure=png_check(quarantine_bytes,q_size);
    else if(q_size>=18&&quarantine_bytes[0]==0&&quarantine_bytes[1]==0&&quarantine_bytes[2]==2){q_magic=8;
        q_structure=tga_check(quarantine_bytes,q_size);
    }
    else if(q_size>=3&&quarantine_bytes[0]==255&&quarantine_bytes[1]==216&&quarantine_bytes[2]==255){q_magic=9;
        q_structure=DENY_UNSUPPORTED;
    }
    q_stage=11;
    int verdict=-1;
    if(amsi_scan(amsi_context,quarantine_bytes,q_size,W("TheSepGuard isolated CDN bytes"),0,&verdict)==0){q_amsi=verdict==0||verdict==1?1:2;
        ok=1;
        q_stage=12;
    }
    if(q_stage==12&&q_magic==8)q_shadow=shadow_check(quarantine_bytes,q_size,q_hash,q_ioc,q_amsi);
    if(q_stage==12&&q_hash==1&&!q_ioc&&q_amsi==1){
        if(q_magic==8)q_profile=profile_tga(quarantine_bytes,q_size);
        else if(q_magic==5){
            q_profile=profile_png(quarantine_bytes,q_size);
            if(!q_profile.issues&&(raster_enabled||q_structure!=ALLOW)){q_raster=rp_png(quarantine_bytes,q_size,&q_icc);
                q_raster_bytes=rp_count;
                if(rp_png_admit(quarantine_bytes,q_size,q_raster,q_icc))q_structure=ALLOW;
            }
        }
    }
    done:
    if(!ok)q_error=GetLastError();
    q_decision=live_decision(r,q_stage==12,q_hash,q_ioc,q_amsi,q_magic,q_structure,q_shadow);
    if(down&&q_decision==LIVE_ALLOW){
        int ready=active&&active()&&GetTickCount64()<=deadline;
        if(!ready)q_decision=LIVE_DENY_STOP;
        q_delivery=live_deliver(q_decision,ready,down,quarantine_bytes,q_size);
    }

    if(q)WinHttpCloseHandle(q);
    if(c)WinHttpCloseHandle(c);
    if(s)WinHttpCloseHandle(s);
    stop_amsi();
    wipe(quarantine_bytes,CAP);
    return ok;
}

static int quarantine_fetch(const Candidate*r){return quarantine_run(r,0,0);}
