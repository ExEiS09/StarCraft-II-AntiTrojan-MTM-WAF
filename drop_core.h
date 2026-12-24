#ifndef DROP_CORE_H
#define DROP_CORE_H
#include "ranked_drop.h"
enum {DROP_ROWS=32,DROP_MAGIC=0x47574447u};
enum {DROP_NONE,DROP_OK,DROP_DISABLED,DROP_ERROR,DROP_LIMIT};
typedef struct {U32 proto,port,own,count,first,last;} DropRow;
typedef struct {U32 magic,status,error,scanned,matched,overflow,used;DropRow rows[DROP_ROWS];RankSummary ranked;} DropSummary;
static void drop_add(DropSummary*d,U32 proto,U32 port,U32 own,U32 ms){
    d->matched++;
    for(U32 i=0;i<d->used;i++){DropRow*r=d->rows+i;if(r->proto==proto&&r->port==port&&r->own==own){r->count++;if(ms<r->first)r->first=ms;if(ms>r->last)r->last=ms;return;}}
    if(d->used==DROP_ROWS){d->overflow++;return;}
    d->rows[d->used++]=(DropRow){proto,port,own,1,ms,ms};
}
#endif
