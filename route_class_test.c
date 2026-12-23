#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "route_class.h"
static enum RouteClass cls(const char *s){return route_class((const U8*)s,(U32)strlen(s));}
int main(void){
    struct {const char *req;enum RouteClass expected;} cases[]={
        {"GET http://" HOST "/a HTTP/1.1\r\n",RC_EU},
        {"CONNECT " HOST ":443 HTTP/1.1\r\n",RC_EU},
        {"GET https://EU-S2-DEPOT.CLASSIC.BLIZZARD.COM/a HTTP/1.1\r\n",RC_EU},
        {"GET http://us-s2-depot.classic.blizzard.com/a HTTP/1.1\r\n",RC_OTHER_DEPOT},
        {"GET http://depot.battle.net/a HTTP/1.1\r\n",RC_OTHER_DEPOT},
        {"GET https://test.battle.net/a HTTP/1.1\r\n",RC_VENDOR},
        {"CONNECT battle.net:443 HTTP/1.1\r\n",RC_VENDOR},
        {"GET http://blizzard.com.example.invalid/a HTTP/1.1\r\n",RC_OTHER},
        {"GET /a HTTP/1.1\r\n",RC_ORIGIN},
        {"GET http:// HTTP/1.1\r\n",RC_INVALID},
        {"GET http://blizzard.com@example.invalid/a HTTP/1.1\r\n",RC_INVALID},
        {"GET http://" HOST ":80@example.invalid/a HTTP/1.1\r\n",RC_INVALID},
        {"CONNECT example.invalid:443 HTTP/1.1\r\n",RC_OTHER},
        {"GET http://" HOST "/a HTTP/1.1",RC_INVALID},
        {"",RC_INVALID}
    };
    for(U32 i=0;i<sizeof(cases)/sizeof(cases[0]);i++)assert(cls(cases[i].req)==cases[i].expected);
    printf("route class %zu/%zu\n",sizeof(cases)/sizeof(cases[0]),sizeof(cases)/sizeof(cases[0]));
}
