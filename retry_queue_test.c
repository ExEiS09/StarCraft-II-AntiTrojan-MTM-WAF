#include <assert.h>
#include <stdio.h>
#include "watch_core.h"
#include "retry_queue.h"
static RetryQueue q;
int main(void){
    U16 a[]={'t','m','p','\\','a',0},b[]={'T','M','P','\\','A',0},bad[]={'.','.','\\','x',0};
    U32 t=0;
    assert(retry_add(&q,0,a,100)==RETRY_NEW&&q.count==1);t++;
    assert(retry_add(&q,0,b,101)==RETRY_MERGED&&q.count==1);t++;
    assert(retry_add(&q,1,a,101)==RETRY_NEW&&q.count==2);t++;
    assert(retry_add(&q,0,bad,100)==RETRY_FULL&&q.count==2);t++;
    assert(!retry_next(&q,99));t++;
    RetryItem*e=retry_next(&q,100);assert(e&&e->root==0&&e->tries==0);t++;
    assert(retry_later(&q,e,100)&&e->tries==1&&e->due==300);t++;
    assert(retry_next(&q,101)->root==1);t++;
    retry_remove(&q,retry_next(&q,101));assert(q.count==1&&!retry_next(&q,299));t++;
    assert(retry_later(&q,e,300)&&e->tries==2&&e->due==700);t++;
    assert(retry_later(&q,e,700)&&e->tries==3&&e->due==1500);t++;
    assert(!retry_later(&q,e,1500)&&q.count==0&&!retry_next(&q,2000));t++;
    for(U32 i=0;i<RETRY_MAX;i++){U16 id[]={'x',(U16)('0'+i/100),(U16)('0'+i/10%10),(U16)('0'+i%10),0};assert(retry_add(&q,0,id,i)==RETRY_NEW);}
    assert(q.count==RETRY_MAX&&retry_add(&q,0,a,0)==RETRY_FULL);t++;
    for(U32 i=0;i<RETRY_MAX;i++){e=retry_next(&q,~0ULL);assert(e&&e->due==i);retry_remove(&q,e);}
    assert(!q.count);t++;
    U16 lock[]={'l','o','c','k','.','d','a','t',0},map[]={'a','.','s','2','m','a',0},wow[]={'a','.','W','O','W','S',0};
    assert(!retry_resource(lock)&&retry_resource(map)&&retry_resource(wow));t++;
    assert(retry_add(&q,0,lock,0)==RETRY_NEW);t++;
    e=retry_next(&q,0);
    assert(retry_busy(&q,e,0,0)&&e->due==200&&!e->deferred);t++;
    assert(retry_busy(&q,e,200,0)&&e->due==600&&!e->deferred);t++;
    assert(retry_busy(&q,e,600,0)&&e->due==1400&&!e->deferred);t++;
    assert(retry_busy(&q,e,1400,0)&&q.count==1&&e->deferred&&e->due==6400);t++;
    for(U32 i=0;i<180;i++){U64 due=e->due;assert(retry_busy(&q,e,due,0)&&e->due==due+5000&&q.count==1&&e->tries==4);}t++;
    assert(!retry_busy(&q,e,e->due,1)&&!q.count);t++;
    assert(retry_add(&q,0,map,0)==RETRY_NEW);e=retry_next(&q,0);t++;
    for(U32 i=0;i<3;i++)assert(retry_busy(&q,e,e->due,0)&&!e->deferred);
    assert(!retry_busy(&q,e,e->due,0)&&q.count==0);t++;
    printf("retry queue %u/%u (incl. saturation and drain)\n",t,t);
}
