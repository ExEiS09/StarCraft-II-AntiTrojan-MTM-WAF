#include <stdio.h>
#include <assert.h>
typedef unsigned int U32;
#include "process_race.h"
int main(void){
    assert(path_open_failure(87,1)==PATH_GONE);
    assert(path_open_failure(1168,1)==PATH_GONE);
    assert(path_open_failure(87,0)==PATH_UNKNOWN);
    assert(path_open_failure(87,-1)==PATH_UNKNOWN);
    assert(path_open_failure(5,1)==PATH_UNKNOWN);
    assert(path_open_failure(6,1)==PATH_UNKNOWN);
    assert(path_query_failure(0)==PATH_GONE);
    assert(path_query_failure(258)==PATH_UNKNOWN);
    assert(path_query_failure(0xffffffffu)==PATH_UNKNOWN);
    puts("process race: 9 checks OK");
}
