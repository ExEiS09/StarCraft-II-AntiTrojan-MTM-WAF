static U32 wh_status,wh_stage,wh_error,wh_length,wh_length_known,wh_type,wh_encoding;
static const U16* wh_types[]={W("нет/неизвестен"),W("octet-stream"),W("text"),W("image"),W("json"),W("иной")};
static int wh_prefix(const U16*s,const U16*p){while(*p){if(!*s||lower(*s++)!=lower(*p++))return 0;}return 1;}
static void wows_head(const Candidate*c){
    HANDLE s=0,h=0,q=0;U32 bytes=4,disable=15;
    wh_status=wh_stage=wh_error=wh_length=wh_length_known=wh_type=wh_encoding=0;
    if(!wows_candidate(c)||!game_closed())return;
    wh_stage=1;s=WinHttpOpen(W("TheSep Guard metadata"),1,0,0,0);
    if(!s||!WinHttpSetTimeouts(s,3000,3000,3000,3000))goto done;
    wh_stage=2;h=WinHttpConnect(s,W("eu-s2-depot.classic.blizzard.com"),443,0);if(!h)goto done;
    wh_stage=3;q=WinHttpOpenRequest(h,W("HEAD"),c->path,0,0,0,0x00800000);
    if(!q||!WinHttpSetOption(q,63,&disable,4))goto done;
    wh_stage=4;if(!WinHttpSendRequest(q,W("Accept-Encoding: identity\r\n"),(U32)-1,0,0,0,0)||!WinHttpReceiveResponse(q,0))goto done;
    wh_stage=5;if(!WinHttpQueryHeaders(q,19|0x20000000u,0,&wh_status,&bytes,0))goto done;
    bytes=4;U32 index=0;
    if(WinHttpQueryHeaders(q,5|0x20000000u,0,&wh_length,&bytes,&index)&&bytes==4){
        U32 extra=0;bytes=4;
        wh_length_known=!WinHttpQueryHeaders(q,5|0x20000000u,0,&extra,&bytes,&index)&&GetLastError()==12150;
    }
    U16 type[128]={0};bytes=sizeof(type);
    if(WinHttpQueryHeaders(q,1,0,type,&bytes,0)){
        type[127]=0;
        wh_type=wh_prefix(type,W("application/octet-stream"))?1:wh_prefix(type,W("text/"))?2:wh_prefix(type,W("image/"))?3:wh_prefix(type,W("application/json"))?4:5;
    }
    wh_encoding=!no_header(q,W("Content-Encoding"));
    wh_stage=6;
    done:if(wh_stage!=6)wh_error=GetLastError();
    if(q)WinHttpCloseHandle(q);
    if(h)WinHttpCloseHandle(h);
    if(s)WinHttpCloseHandle(s);
}
