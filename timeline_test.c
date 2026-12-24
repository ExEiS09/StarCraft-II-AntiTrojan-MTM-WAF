#include <assert.h>
#include <stdio.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "request_meta.h"
#include "route_class.h"
#include "history_diag.h"
#include "timeline.h"
int main(void){
    Timeline t={0};TimelineRow r={0};
    assert(!timeline_count(&t)&&!timeline_at(&t,0));
    r.key.result=H_DENIED;r.parse=0;r.decision=2;r.start_ms=100;r.end_ms=110;
    timeline_add(&t,r);
    assert(timeline_count(&t)==1&&timeline_at(&t,0)->key.result==H_DENIED);
    assert(!timeline_at(&t,1)&&!timeline_dropped(&t));
    for(U32 i=1;i<TL_CAP+17;i++){r.start_ms=i*100;r.end_ms=r.start_ms+5;r.key.result=H_SENT;r.received=500;r.sent=500;timeline_add(&t,r);}
    assert(timeline_count(&t)==TL_CAP&&timeline_dropped(&t)==17);
    for(U32 i=0;i<TL_CAP;i++){const TimelineRow*p=timeline_at(&t,i);assert(p&&p->start_ms==(i+17)*100&&p->received==p->sent&&p->key.result==H_SENT);}
    assert(!timeline_at(&t,TL_CAP));
    puts("timeline order, rollover, outcomes and bounds OK");
}
