#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "shadow_tga.h"
#include "live_policy.h"
#include "no_preview.h"
#include "checked_preview.h"
static int on(void){return 1;}
static int off(void){return 0;}
static U8 received[512];static U32 received_n;
static int cp_test_sink(void*ctx,const U8*b,U32 n){(void)ctx;if(n>sizeof(received)-received_n)return -1;memcpy(received+received_n,b,n);received_n+=n;return (int)n;}
static Candidate make(const char*ext,const U8*d){
    U8 req[REQ_MAX];Candidate c={0};U32 n=request_fixture(req,d);memcpy(req+sizeof("GET http://" HOST "/")-1+64,ext,5);
    assert(candidate(req,n,&c));return c;
}
static int sha(const U8*b,U32 n,U8*d){return SHA256(b,n,d)!=0;}
static U8 legacy_big[260225],legacy_small[65665];
static void putle(U8*b,U32 v){for(U32 k=0;k<4;k++)b[k]=(U8)(v>>(8*k));}
static void legacy_fixture(U8*b,U32 w,U32 h,U32 fourcc){
    putle(b,0x20534444);putle(b+4,124);putle(b+8,0x1007);putle(b+12,h);putle(b+16,w);
    putle(b+76,32);putle(b+80,4);putle(b+84,fourcc);putle(b+108,0x1000);
}
int main(void){
    enum CheckedFormat fmt;
    U8 d[32];assert(sha(png_fixture,sizeof(png_fixture),d));Candidate p=make(".s2mv",d),map=make(".s2ma",d);
    assert(cp_format(png_fixture,sizeof(png_fixture))==CP_PNG);
    assert(cp_format(tga_fixture,sizeof(tga_fixture))==CP_TGA);
    U8 dds[160]={0};dds[0]='D';dds[1]='D';dds[2]='S';dds[3]=' ';dds[4]=124;
    dds[8]=7;dds[9]=16;dds[10]=8;dds[12]=8;dds[16]=8;dds[20]=32;dds[76]=32;dds[80]=4;dds[84]='D';dds[85]='X';dds[86]='T';dds[87]='1';dds[109]=16;
    assert(cp_format(dds,sizeof(dds))==CP_DDS);
    assert(cp_format(dds,sizeof(dds)-1)==CP_REJECT);
    assert(cp_format(png_fixture,sizeof(png_fixture)-1)==CP_REJECT);
    assert(cp_format(tga_fixture,sizeof(tga_fixture)-1)==CP_REJECT);
    U8 bad[]={'M','Z',1,2},jpeg[]={255,216,255,0};assert(cp_format(jpeg,sizeof(jpeg))==CP_REJECT);
    assert(cp_decide(&p,bad,sizeof(bad),1,1,&fmt)==NP_SIGNATURE);
    assert(cp_decide(&map,png_fixture,sizeof(png_fixture),1,1,&fmt)==NP_TYPE);
    assert(cp_decide(&p,png_fixture,sizeof(png_fixture),0,1,&fmt)==NP_HASH);
    assert(cp_decide(&p,png_fixture,sizeof(png_fixture),1,0,&fmt)==NP_AMSI);
    assert(cp_decide(&p,png_fixture,sizeof(png_fixture),1,1,&fmt)==NP_OK&&fmt==CP_PNG);
    assert(cp_decide(&p,jpeg,sizeof(jpeg),1,1,&fmt)==NP_IMAGE_MAGIC);
    assert(cp_decide(&p,png_fixture,sizeof(png_fixture),1,1,&fmt)==NP_OK);
    CheckedLedger l={0};LiveReceipt r;Channel ch={0,cp_test_sink,0};
    assert(np_deliver(&p,NP_OK,&ch,png_fixture,sizeof(png_fixture),on,&r)==0&&!received_n);
    assert(cp_deliver(&l,&p,NP_HASH,fmt,&ch,png_fixture,sizeof(png_fixture),on,&r)==0&&!received_n&&!l.count);
    assert(cp_deliver(&l,&p,NP_OK,fmt,&ch,png_fixture,sizeof(png_fixture),off,&r)==0&&!received_n&&!l.count);
    assert(cp_deliver(&l,&p,NP_OK,fmt,&ch,png_fixture,sizeof(png_fixture),on,&r)==1&&r.complete&&r.body==sizeof(png_fixture)&&l.count==1);
    U32 n=0;assert(cp_find(&l,d,&n)&&n==sizeof(png_fixture));
    assert(cp_register(&l,d,n)&&l.count==1&&!cp_register(&l,d,n+1));
    assert(cp_cache_match(&l,d,png_fixture,sizeof(png_fixture),sha));
    assert(!cp_cache_match(&l,d,png_fixture,sizeof(png_fixture)-1,sha));
    U8 altered[sizeof(png_fixture)];memcpy(altered,png_fixture,sizeof(altered));altered[20]^=1;
    assert(!cp_cache_match(&l,d,altered,sizeof(altered),sha));
    U16 name[73]={0};name[0]='x';name[1]='\\';for(U32 i=0;i<64;i++)name[2+i]=p.path[1+i];for(U32 i=0;i<5;i++)name[66+i]=p.path[65+i];
    U8 actual[32];assert(cp_name_digest(name,actual)&&bytes_eq(actual,d,32));
    name[2]='X';assert(!cp_name_digest(name,actual));name[2]=p.path[1];
    for(U32 i=1;i<CP_MAX;i++){memset(actual,(int)i,32);assert(cp_register(&l,actual,1));}
    memset(actual,0xaa,32);assert(!cp_register(&l,actual,1)&&l.count==CP_MAX);
    CPInfo info;
    legacy_fixture(legacy_big,512,508,0x35545844);
    assert(dds_profile_check(legacy_big,260224)==DDS_FLAGS);
    assert(cp_format_info(legacy_big,260224,&info)==CP_DDS&&info.kind==CP_DDS&&info.legacy&&info.secondary==DDS_OK&&info.w==512&&info.h==508);
    assert(cp_format_info(legacy_big,260223,&info)==CP_REJECT&&info.secondary==DDS_LENGTH);
    assert(cp_format_info(legacy_big,260225,&info)==CP_REJECT&&info.secondary==DDS_LENGTH);
    legacy_fixture(legacy_small,256,256,0x35545844);
    assert(cp_format_info(legacy_small,65664,&info)==CP_DDS&&info.legacy&&info.secondary==DDS_OK);
    legacy_small[32]=1;assert(cp_format_info(legacy_small,65664,&info)==CP_REJECT&&info.secondary==DDS_RESERVED);legacy_small[32]=0;
    putle(legacy_small+20,65536);assert(cp_format_info(legacy_small,65664,&info)==CP_REJECT&&info.secondary==DDS_FLAGS);putle(legacy_small+20,0);
    putle(legacy_small+28,1);assert(cp_format_info(legacy_small,65664,&info)==CP_REJECT&&info.secondary==DDS_FLAGS);putle(legacy_small+28,0);
    putle(legacy_small+16,255);assert(cp_format_info(legacy_small,65664,&info)==CP_REJECT&&info.secondary==DDS_DIM);putle(legacy_small+16,256);
    putle(legacy_small+84,0x30315844);assert(cp_format_info(legacy_small,65664,&info)==CP_REJECT&&info.secondary==DDS_FOURCC);
    putle(legacy_small+84,0x35545844);
    assert(cp_format_info(jpeg,sizeof(jpeg),&info)==CP_REJECT&&info.kind==4);
    assert(cp_format_info(png_fixture,sizeof(png_fixture),&info)==CP_PNG&&info.kind==CP_PNG);
    puts("checked previews: format, strict separation, send, ledger, name and cap checks passed");
}
