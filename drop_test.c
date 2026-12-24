#include <stdio.h>
#include <assert.h>
typedef unsigned int U32;
#include "drop_core.h"
int main(void){
    DropSummary d={0};
    drop_add(&d,6,443,1,500);
    drop_add(&d,6,443,1,250);
    drop_add(&d,6,443,1,700);
    assert(d.used==1&&d.matched==3&&d.rows[0].count==3&&d.rows[0].first==250&&d.rows[0].last==700);
    drop_add(&d,6,443,0,200);drop_add(&d,17,443,1,800);
    assert(d.used==3);
    for(U32 i=0;i<DROP_ROWS-3;i++)drop_add(&d,6,i,1,i);
    assert(d.used==DROP_ROWS&&d.overflow==0);
    drop_add(&d,6,8000,1,1);
    assert(d.overflow==1&&d.used==DROP_ROWS);
    drop_add(&d,6,443,1,100);
    assert(d.rows[0].first==100&&d.rows[0].count==4&&d.matched==DROP_ROWS+4);
    puts("WFP aggregate: 5 checks OK");
}
