#ifndef HELPER_LIFETIME_H
#define HELPER_LIFETIME_H
/* The two waitable objects belong to the verified parent/stop pair. */
#define HELPER_INFINITE 0xffffffffu
typedef U32 (*HelperWait)(U32,const HANDLE*,int,U32);
static U32 helper_wait_end(HelperWait wait,HANDLE parent,HANDLE stop){
    HANDLE handles[2]={parent,stop};
    return wait(2,handles,0,HELPER_INFINITE);
}
static U32 helper_wait_result(U32 outcome){return outcome==0||outcome==1?0:15;}
/* 15 is emitted only after install, a failed/unexpected wait and verified
 * removal. 16 supersedes it if removal cannot be verified. */
static int helper_rollback_confirmed(U32 rc){return rc==0||rc==15;}
#endif
