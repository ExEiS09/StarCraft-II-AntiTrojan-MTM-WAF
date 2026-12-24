#ifndef TIMELINE_H
#define TIMELINE_H
/* Bounded metadata only; one writer; consumed after worker join. */
enum {TL_CAP=128,TL_NO_PARSE=0xffffffffu};
typedef struct {HistoryRow key;U32 start_ms,end_ms,parse,decision,http,stage,received,sent;} TimelineRow;
typedef struct {TimelineRow rows[TL_CAP];U32 total;} Timeline;
static void timeline_add(Timeline*t,TimelineRow row){t->rows[t->total%TL_CAP]=row;t->total++;}
static U32 timeline_count(const Timeline*t){return t->total<TL_CAP?t->total:TL_CAP;}
static U32 timeline_dropped(const Timeline*t){return t->total-timeline_count(t);}
static const TimelineRow*timeline_at(const Timeline*t,U32 i){
    if(i>=timeline_count(t))return 0;
    return t->rows+((timeline_dropped(t)+i)%TL_CAP);
}
#endif
