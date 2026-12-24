#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "shadow_tga.h"
#include "live_policy.h"
#include "no_preview.h"
static U32 received;
static int sink_np(void*ctx,const U8*b,U32 n){(void)ctx;(void)b;received+=n;return (int)n;}
static int on(void){return 1;}
static int off(void){return 0;}
static Candidate make(const char*ext){
    U8 req[REQ_MAX],d[32];Candidate c={0};
    for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    U32 n=request_fixture(req,d);memcpy(req+sizeof("GET http://" HOST "/")-1+64,ext,5);
    assert(candidate(req,n,&c));return c;
}
static U8 reply_buf[256];static U32 reply_n;
static int reply_sink(void*ctx,const U8*b,U32 n){(void)ctx;if(n>sizeof(reply_buf)-reply_n)return -1;memcpy(reply_buf+reply_n,b,n);reply_n+=n;return (int)n;}
int main(void){
    assert(np_selftest());
    U8 b[]={5,2,0,6,42};Candidate good=make(".s2gs"),map=make(".s2ma"),preview=make(".s2mv"),wows=make(".wows");
    assert(np_cap(np_kind(&map))==NP_MAP_CAP);
    assert(np_cap(np_kind(&good))==CAP);
    assert(np_decide(&preview,b,sizeof(b),1,1,0,1)==NP_TYPE);
    assert(np_decide(&wows,b,sizeof(b),1,1,0,1)==NP_TYPE);
    assert(np_decide(&good,b,sizeof(b),1,1,0,1)==NP_OK);
    assert(np_decide(&good,b,sizeof(b),0,1,0,1)==NP_UPSTREAM);
    assert(np_decide(&good,b,sizeof(b),1,0,0,1)==NP_HASH);
    assert(np_decide(&good,b,sizeof(b),1,1,1,1)==NP_IOC);
    assert(np_decide(&good,b,sizeof(b),1,1,0,0)==NP_AMSI);
    assert(np_decide(&good,b,CAP+1,1,1,0,1)==NP_LIMIT);
    U8 mz[]={'M','Z'};assert(np_decide(&good,mz,sizeof(mz),1,1,0,1)==NP_SIGNATURE);
    U8 png[]={137,80,78,71,13,10,26,10};assert(np_decide(&good,png,sizeof(png),1,1,0,1)==NP_IMAGE_MAGIC);
    U8 mpq[]={'M','P','Q',26};assert(np_decide(&map,mpq,sizeof(mpq),1,1,0,1)==NP_OK);
    Channel ch={0,sink_np,0};LiveReceipt rec;
    assert(np_deliver(&preview,NP_OK,&ch,b,sizeof(b),on,&rec)==0&&!received);
    assert(np_deliver(&wows,NP_OK,&ch,b,sizeof(b),on,&rec)==0&&!received);
    assert(np_deliver(&good,NP_HASH,&ch,b,sizeof(b),on,&rec)==0&&!received);
    assert(np_deliver(&good,NP_OK,&ch,b,sizeof(b),off,&rec)==0&&!received);
    assert(np_deliver(&good,NP_OK,&ch,b,sizeof(b),on,&rec)==1&&rec.body==sizeof(b)&&rec.complete&&received==rec.header+rec.body);
    good.digest[0]^=1;assert(np_kind(&good)==NP_OTHER);
    const U8 gif[]="GIF89a",webp[]="RIFF1234WEBP",dds[]="DDS ",tiff[]={'I','I',42,0};
    U8 tga[21]={0};tga[2]=2;tga[12]=1;tga[14]=1;tga[16]=24;
    assert(np_header(gif,6)==NP_HDR_IMAGE);
    assert(np_header(webp,12)==NP_HDR_IMAGE);
    assert(np_header(dds,4)==NP_HDR_IMAGE);
    assert(np_header(tiff,4)==NP_HDR_IMAGE);
    assert(np_header(tga,sizeof(tga))==NP_HDR_IMAGE);
    assert(np_header(tga,sizeof(tga)-1)==NP_HDR_OTHER);
    const U16 mime1[]={'I','m','a','g','e','/','p','n','g',0};
    const U16 mime2[]={'a','p','p','l','i','c','a','t','i','o','n','/','o','c','t','e','t','-','s','t','r','e','a','m',0};
    const U16 mime3[]={'a',',','b',0},mime4[]={0};
    assert(np_mime(mime1)==NP_MIME_IMAGE);
    assert(np_mime(mime2)==NP_MIME_OTHER);
    assert(np_mime(mime3)==NP_MIME_BAD);
    assert(np_mime(mime4)==NP_MIME_BAD);
    received=0;assert(!np_deliver(&map,np_decide(&map,tga,sizeof(tga),1,1,0,1),&ch,tga,sizeof(tga),on,&rec)&&!received);
    Channel reply={0,reply_sink,0};
    assert(np_missing_preview(1,0,QC_OK,&preview));
    assert(!np_missing_preview(0,0,QC_OK,&preview));
    assert(!np_missing_preview(1,1,QC_OK,&preview));
    assert(!np_missing_preview(1,0,QC_HOST,&preview));
    assert(!np_missing_preview(1,0,QC_OK,&map));
    assert(!np_missing_preview(1,0,QC_OK,&wows));
    assert(np_send_denial(&reply,1)&&reply_n==sizeof(np_missing_response)-1&&memcmp(reply_buf,np_missing_response,reply_n)==0);
    assert(memcmp(reply_buf,"HTTP/1.1 404 Not Found\r\n",24)==0&&memcmp(reply_buf+reply_n-4,"\r\n\r\n",4)==0);
    reply_n=0;
    assert(np_send_denial(&reply,0)&&reply_n==sizeof(deny_response)-1&&memcmp(reply_buf,deny_response,reply_n)==0);
    puts("No Previews policy/send/image 40/40");
}
