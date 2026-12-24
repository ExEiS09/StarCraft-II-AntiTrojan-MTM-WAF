#include <assert.h>
#include <stdio.h>
typedef unsigned int U32;
typedef void* HANDLE;
#include "helper_lifetime.h"
static HANDLE parent=(HANDLE)1,stop=(HANDLE)2;
static U32 result,called;
static U32 simulated_wait(U32 count,const HANDLE*h,int all,U32 timeout){
    assert(count==2&&h[0]==parent&&h[1]==stop&&all==0);
    assert(timeout==0xffffffffu);
    called++;
    return result;
}
int main(void){
    result=1;assert(helper_wait_end(simulated_wait,parent,stop)==1);
    result=0;assert(helper_wait_end(simulated_wait,parent,stop)==0);
    result=0xffffffffu;assert(helper_wait_end(simulated_wait,parent,stop)==0xffffffffu);
    assert(called==3);
    assert(helper_wait_result(0)==0&&helper_wait_result(1)==0);
    assert(helper_wait_result(258)==15&&helper_wait_result(0xffffffffu)==15);
    assert(helper_rollback_confirmed(0)&&helper_rollback_confirmed(15));
    assert(!helper_rollback_confirmed(16)&&!helper_rollback_confirmed(14)&&!helper_rollback_confirmed(0xffffffffu));
    puts("helper lifetime: wait arguments, stop, parent exit, wait failure, rollback outcomes OK");
}
