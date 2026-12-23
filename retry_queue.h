#ifndef RETRY_QUEUE_H
#define RETRY_QUEUE_H
#define RETRY_MAX 256u
#define RETRY_ATTEMPTS 4u
typedef struct {U32 used,root,tries,deferred;U64 due;U16 name[901];} RetryItem;
typedef struct {RetryItem items[RETRY_MAX];U32 count;} RetryQueue;
enum RetryResult {RETRY_NEW=1,RETRY_MERGED=2,RETRY_FULL=0};
static enum RetryResult retry_add(RetryQueue*q,U32 root,const U16*name,U64 now){
    U32 n=length(name),empty=RETRY_MAX;
    if(!valid_rel(name,n))return RETRY_FULL;
    for(U32 i=0;i<RETRY_MAX;i++){
        RetryItem *e=&q->items[i];
        if(!e->used){if(empty==RETRY_MAX)empty=i;continue;}
        if(e->root==root&&equal_i(e->name,name))return RETRY_MERGED;
    }
    if(empty==RETRY_MAX)return RETRY_FULL;
    RetryItem*e=&q->items[empty];
    e->used=1;e->root=root;e->tries=0;e->deferred=0;e->due=now;
    for(U32 i=0;i<=n;i++)e->name[i]=name[i];
    q->count++;
    return RETRY_NEW;
}
static void retry_remove(RetryQueue*q,RetryItem*e){
    if(e->used){e->used=0;q->count--;}
}
static int retry_later(RetryQueue*q,RetryItem*e,U64 now){
    e->tries++;
    if(e->tries>=RETRY_ATTEMPTS){retry_remove(q,e);return 0;}
    e->due=now+(100ULL<<e->tries);
    return 1;
}
static int retry_resource(const U16*name){
    const U16 wows[]={'.','w','o','w','s',0};
    U32 n=length(name);
    if(suffix(name,wows))return 1;
    return n>=5&&name[n-5]=='.'&&lower(name[n-4])=='s'&&name[n-3]=='2';
}
static int retry_busy(RetryQueue*q,RetryItem*e,U64 now,int final){
    if(final){retry_remove(q,e);return 0;}
    if(e->tries<RETRY_ATTEMPTS-1){e->tries++;e->due=now+(100ULL<<e->tries);return 1;}
    if(retry_resource(e->name)){retry_remove(q,e);return 0;}
    e->tries=RETRY_ATTEMPTS;
    e->deferred=1;
    e->due=now+5000;
    return 1;
}
static RetryItem*retry_next(RetryQueue*q,U64 now){
    RetryItem*best=0;
    for(U32 i=0;i<RETRY_MAX;i++){
        RetryItem*e=&q->items[i];
        if(e->used&&e->due<=now&&(!best||e->due<best->due))best=e;
    }
    return best;
}
#endif
