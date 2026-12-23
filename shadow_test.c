#include <assert.h>
#include <stdio.h>
#include "shadow_tga.h"
int main(void){shadow_suite();
    assert(shadow_ok==22&&!shadow_fail);
    printf("shadow TGA: %u/%u passed\n",shadow_ok,shadow_ok+shadow_fail);
}
