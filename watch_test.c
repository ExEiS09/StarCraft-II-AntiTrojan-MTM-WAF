#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "watch_core.h"
static U32 called;
static int accept_event(const U16*p,U32 action,void*ctx){(void)ctx;assert(valid_rel(p,length(p)));assert(action==1||action==3||action==5);called++;return 0;}
static int stop(const U16*p,U32 a,void*c){(void)p;(void)a;(void)c;return 1;}
static void put(U8*b,U32 v){for(int i=0;i<4;i++)b[i]=(U8)(v>>(8*i));}
static U32 event(U8*b,U32 next,U32 action,const char*name){U32 l=strlen(name);put(b,next);put(b+4,action);put(b+8,l*2);for(U32 i=0;i<l;i++){b[12+2*i]=name[i];b[13+2*i]=0;}return 12+l*2;}
int main(void){
 U16 preview[]={'.','s','2','m','v',0},odd[]={'.','s','2','m','a',0};
 U8 cab[]={'M','S','C','F'},mz[]={'M','Z'},elf[]={127,'E','L','F'},dds[]={'D','D','S',' '};
 assert(inspect_header(preview,4,cab,4)==CAB_HEADER);
 assert(inspect_header(preview,2,mz,2)==EXEC_HEADER);
 assert(inspect_header(odd,4,elf,4)==EXEC_HEADER);
 assert(inspect_header(preview,4194305,dds,4)==LARGE_PREVIEW);
 assert(inspect_header(preview,4194304,dds,4)==NORMAL);
 assert(inspect_header(odd,4194305,dds,4)==NORMAL);
 assert(inspect_header(preview,2,dds,0)==NORMAL);
 U8 b[256]={0};U32 n=event(b,0,1,"a.s2mv");
 assert(parse_events(b,n,accept_event,0)==0&&called==1);
 assert(parse_events(b,n,stop,0)==1);
 n=event(b,0,5,"tmp\\a.s2mv");assert(parse_events(b,n,accept_event,0)==0&&called==2);
 n=event(b,0,2,"a.s2mv");assert(parse_events(b,n,accept_event,0)==0&&called==2);
 n=event(b,0,1,"..\\x");assert(parse_events(b,n,accept_event,0)==-1);
 n=event(b,0,1,"C:x");assert(parse_events(b,n,accept_event,0)==-1);
 n=event(b,0,1,"foo.\\x");assert(parse_events(b,n,accept_event,0)==-1);
 n=event(b,0,1,"x");put(b+8,3);assert(parse_events(b,n,accept_event,0)==-1);
 n=event(b,0,1,"x");assert(parse_events(b,n-1,accept_event,0)==-1);
 n=event(b,16,1,"x");n=16+event(b+16,0,3,"y");assert(parse_events(b,n,accept_event,0)==0&&called==4);
 assert(parse_events(b,0,accept_event,0)==-1);
 n=event(b,4,1,"x");assert(parse_events(b,n,accept_event,0)==-1);
 U16 name[100];for(U32 i=0;i<64;i++)name[i]=iocs[0][i];name[64]='.';name[65]='x';name[66]=0;assert(ioc_name(name));name[0]='8';assert(!ioc_name(name));
 U8 digest[32];for(U32 i=0;i<32;i++)digest[i]=iocbyte(0,i);assert(ioc_digest(digest));digest[0]^=1;assert(!ioc_digest(digest));
 U8 ref[40]={0};for(U32 i=0;i<32;i++)ref[i+8]=iocbyte(1,i);assert(ioc_reference(ref,40));assert(!ioc_reference(ref,39));
 U8 img[128]={0};assert(!preview_format(preview,img,128));assert(preview_format(preview,img,20));img[0]='D';img[1]='D';img[2]='S';img[3]=' ';img[4]=124;assert(preview_format(preview,img,128));img[4]=0;assert(!preview_format(preview,img,128));
 puts("29 assertions passed: signature, size, event parsing, path validation and stop signal.");
}
