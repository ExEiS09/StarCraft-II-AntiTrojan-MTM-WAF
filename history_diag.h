#ifndef HISTORY_DIAG_H
#define HISTORY_DIAG_H
enum {H_DENIED,H_SENT,H_PARTIAL,H_ERROR,H_MISSING,H_RESULTS};
enum {H_ROWS=32,H_PHASES=3};
typedef struct {U32 route,method,ext,result,count;} HistoryRow;
typedef struct {HistoryRow rows[H_ROWS];U32 used,overflow,total;} HistoryBucket;
static U32 history_extension(Meta m){
    U16 a=lower(m.suffix_safe[3]),b=lower(m.suffix_safe[4]);
    if(m.suffix_safe[0]!='.')return 0;
    if(lower(m.suffix_safe[1])=='w'&&lower(m.suffix_safe[2])=='o'&&a=='w'&&b=='s')return 1;
    if(lower(m.suffix_safe[1])=='s'&&m.suffix_safe[2]=='2'&&a>='a'&&a<='z'&&b>='a'&&b<='z')return 2+26*(a-'a')+b-'a';
    return 0;
}
static HistoryRow history_key(const U8 *req,U32 n){
    HistoryRow row={route_class(req,n),request_shape(req,n),history_extension(request_meta(req,n)),H_ERROR,1};
    return row;
}
static void history_add(HistoryBucket *b,HistoryRow row){
    b->total++;
    for(U32 i=0;i<b->used;i++){
        HistoryRow *r=b->rows+i;
        if(r->route==row.route&&r->method==row.method&&r->ext==row.ext&&r->result==row.result){r->count++;return;}
    }
    if(b->used==H_ROWS){b->overflow++;return;}
    b->rows[b->used++]=row;
}
#endif
