#ifndef RANKED_DROP_H
#define RANKED_DROP_H
enum {RANK_ROWS=16,RANK_PORT=3724};
typedef struct {U32 family,proto,addr[4],count,first,last;} RankRow;
typedef struct {U32 status,error,scanned,matched,not_external,missing,overflow,used;RankRow rows[RANK_ROWS];} RankSummary;
static int rank_external(U32 family,const U32*a){
    if(family==4){
        U32 x=a[0],p=x>>24,q=(x>>16)&255;
        if(!p||p==10||p==127||p>=224||(p==100&&q>=64&&q<=127)||(p==169&&q==254)||(p==172&&q>=16&&q<=31)||(p==192&&q==168)||(p==198&&(q==18||q==19)))return 0;
        return 1;
    }
    if(family==6){const unsigned char*b=(const unsigned char*)a;return (b[0]&0xe0)==0x20;}
    return 0;
}
/* Exactly our own SC2 drop, correct destination, protocol and address flags.
   No local source address, payload, or user identity is retained. */
static void rank_add(RankSummary*d,U32 own,U32 flags,U32 ipversion,U32 proto,U32 port,const U32*addr,U32 ms){
    if(!own||!(flags&0x10)||port!=RANK_PORT||!(flags&1)||(proto!=6&&proto!=17))return;
    d->matched++;
    if((flags&0x104)!=0x104||!addr||ipversion>1){d->missing++;return;}
    U32 family=ipversion==0?4:6;
    if(!rank_external(family,addr)){d->not_external++;return;}
    U32 n=family==4?1:4;
    for(U32 i=0;i<d->used;i++){
        RankRow*r=d->rows+i;U32 j=0;
        if(r->family!=family||r->proto!=proto)continue;
        for(;j<n&&r->addr[j]==addr[j];j++){}
        if(j==n){r->count++;if(ms<r->first)r->first=ms;if(ms>r->last)r->last=ms;return;}
    }
    if(d->used==RANK_ROWS){d->overflow++;return;}
    RankRow*r=d->rows+d->used++;r->family=family;r->proto=proto;r->count=1;r->first=r->last=ms;
    for(U32 j=0;j<n;j++)r->addr[j]=addr[j];
}
#endif
