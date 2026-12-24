#include <assert.h>
#include <stdio.h>
typedef unsigned int U32;
#include "ranked_drop.h"
int main(void){
 RankSummary d={0};U32 ip[4]={0x08080808,0,0,0};
 rank_add(&d,0,0x115,0,6,3724,ip,30);
 rank_add(&d,1,0x115,0,6,443,ip,30);
 rank_add(&d,1,0x115,0,1,3724,ip,30);
 rank_add(&d,1,0x105,0,6,3724,ip,30);
 assert(d.matched==0&&d.used==0);
 rank_add(&d,1,0x111,0,6,3724,ip,10);
 assert(d.missing==1);
 rank_add(&d,1,0x115,0,6,3724,ip,30);
 rank_add(&d,1,0x115,0,6,3724,ip,20);
 rank_add(&d,1,0x115,0,17,3724,ip,100);
 assert(d.used==2&&d.rows[0].count==2&&d.rows[0].first==20&&d.rows[0].last==30);
 ip[0]=0xc0a80101;rank_add(&d,1,0x115,0,6,3724,ip,20);
 assert(d.not_external==1&&d.used==2);
 ip[0]=0;((unsigned char*)ip)[0]=0x20;((unsigned char*)ip)[1]=1;
 rank_add(&d,1,0x115,1,17,3724,ip,10);assert(d.used==3&&d.rows[2].family==6);
 for(U32 i=0;i<RANK_ROWS-3;i++){ip[0]=0x09090000+i;rank_add(&d,1,0x115,0,6,3724,ip,10);}
 assert(d.used==RANK_ROWS&&d.overflow==0);
 ip[0]=0x090a0000;rank_add(&d,1,0x115,0,6,3724,ip,10);assert(d.overflow==1);
 puts("ranked endpoint aggregation: filters, missing, privacy, IPv4/IPv6, grouping and cap OK");
}
