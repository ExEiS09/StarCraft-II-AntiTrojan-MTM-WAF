#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "request_meta.h"
#include "route_class.h"
#include "history_diag.h"
static HistoryRow key(const char *s){return history_key((const U8*)s,(U32)strlen(s));}
int main(void){
    HistoryRow a=key("GET http://" HOST "/abc.s2ml?secret=1 HTTP/1.1\r\n\r\n");
    assert(a.route==RC_EU&&a.method==0&&a.ext==2+26*12+11);
    HistoryRow b=key("GET http://" HOST "/abc.WOWS HTTP/1.1\r\n\r\n");
    assert(b.ext==1);
    assert(key("GET http://service.battle.net/profile HTTP/1.1\r\n\r\n").route==RC_VENDOR);
    assert(key("GET http://" HOST "/abc.secret HTTP/1.1\r\n\r\n").ext==0);
    assert(key("GET http://" HOST "/abc.s2x9 HTTP/1.1\r\n\r\n").ext==0);
    assert(key("").route==RC_INVALID);
    HistoryBucket buckets[H_PHASES]={0};
    a.result=H_DENIED;
    history_add(buckets,a);history_add(buckets,a);
    assert(buckets[0].used==1&&buckets[0].rows[0].count==2&&buckets[0].total==2);
    a.result=H_SENT;history_add(buckets,a);
    assert(buckets[0].used==2);
    history_add(buckets+1,a);
    assert(buckets[1].total==1&&buckets[0].total==3);
    for(U32 i=0;i<H_ROWS+1;i++){a.ext=i+2;history_add(buckets+2,a);}
    assert(buckets[2].used==H_ROWS&&buckets[2].overflow==1&&buckets[2].total==H_ROWS+1);
    puts("history diagnostic 10/10");
}
