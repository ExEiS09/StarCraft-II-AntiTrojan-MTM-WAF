#ifndef NET_H
#define NET_H
#include "http_gate.h"
#ifdef WINDOWS
typedef unsigned long long Sock;
#define BADSOCK ((Sock)-1)
typedef struct { U16 family,port;
    U32 addr;
    U8 zero[8];
} Address;
extern int WSAStartup(U16,void*),WSACleanup(void);
extern Sock socket(int,int,int),accept(Sock,void*,int*);
extern int bind(Sock,const void*,int),listen(Sock,int),connect(Sock,const void*,int),getsockname(Sock,void*,int*),setsockopt(Sock,int,int,const char*,int);
extern int send(Sock,const char*,int,int),recv(Sock,char*,int,int),shutdown(Sock,int),closesocket(Sock);
static int net_start(void){static U8 wsa[512] __attribute__((aligned(8)));
    return WSAStartup(0x0202,wsa)==0;
}
static void net_stop(void){WSACleanup();
}
static int set_timeout(Sock s){int ms=1000;
    return setsockopt(s,0xffff,0x1005,(const char*)&ms,4)==0&&setsockopt(s,0xffff,0x1006,(const char*)&ms,4)==0;
}
static int exclusive(Sock s){int yes=1;
    return setsockopt(s,0xffff,-5,(const char*)&yes,4)==0;
}
static void address_init(Address*a){a->family=2;
    a->port=0;
    a->addr=0x0100007f;
    for(U32 i=0;i<8;i++)a->zero[i]=0;
}
#define HALFCLOSE 1
#define NOPIPE 0
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <sys/time.h>
typedef int Sock;
typedef struct sockaddr_in Address;
#define BADSOCK (-1)
#define closesocket close
#define HALFCLOSE SHUT_WR
#define NOPIPE MSG_NOSIGNAL
static int net_start(void){return 1;
}
static void net_stop(void){}
static int set_timeout(Sock s){struct timeval t={1,0};
    return setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t))==0&&setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))==0;
}
static int exclusive(Sock s){(void)s;
    return 1;
}
static void address_init(Address*a){*a=(Address){0};
    a->sin_family=AF_INET;
    a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);
}
#endif
static int recv_sock(void*ctx,U8*b,U32 n){return (int)recv(*(Sock*)ctx,(void*)b,(int)n,0);
}
static int send_sock(void*ctx,const U8*b,U32 n){return (int)send(*(Sock*)ctx,(const void*)b,(int)n,NOPIPE);
}
static Channel channel(Sock*s){Channel c={recv_sock,send_sock,s};
    return c;
}
static void cleanup_sock(Sock*s){if(*s!=BADSOCK){closesocket(*s);
        *s=BADSOCK;
    }}
static int pair(Sock*c,Sock*s){
    *c=*s=BADSOCK;
    Sock l=socket(2,1,6);
    if(l==BADSOCK)return 0;
    Address a;
    address_init(&a);
#ifdef WINDOWS
    int alen=sizeof(a);
#else
    socklen_t alen=sizeof(a);
#endif
    int ok=exclusive(l)&&bind(l,(void*)&a,sizeof(a))==0&&getsockname(l,(void*)&a,&alen)==0&&listen(l,1)==0;
    if(ok){*c=socket(2,1,6);
        ok=*c!=BADSOCK&&set_timeout(*c)&&connect(*c,(void*)&a,sizeof(a))==0;
    }
    if(ok){*s=accept(l,0,0);
        ok=*s!=BADSOCK&&set_timeout(*s);
    }
    cleanup_sock(&l);
    if(!ok){cleanup_sock(c);
        cleanup_sock(s);
    }return ok;
}
static U32 net_pass,net_fail,net_allow,net_deny,net_bytes;
static int scenario(HashFn hash,int mode){
    Sock u=BADSOCK,g=BADSOCK,d=BADSOCK,r=BADSOCK;
    U8 digest[32],hdr[128],received[256],oversized[128];
    U32 got=0;
    int good=mode==0,ok=0;
    const U8*body=png_fixture;
    U32 len=sizeof(png_fixture);
    if(!hash(body,len,digest)||!pair(&u,&g)||!pair(&d,&r))goto done;
    Channel source=channel(&u),up=channel(&g),down=channel(&d),consumer=channel(&r);
    if(mode==1)digest[0]^=1;
    if(mode==2)len--;
    U32 hlen=response_header(hdr,mode==3?CAP+1:sizeof(png_fixture));
    if(mode==4){const U8 bad[]="HTTP/1.1 200 OK\r\nContent-Length: 72\r\nTransfer-Encoding: chunked\r\n\r\n";
        hlen=sizeof(bad)-1;
        for(U32 i=0;i<hlen;i++)hdr[i]=bad[i];
    }
    if(mode==5){for(U32 i=0;i<len;i++)oversized[i]=body[i];
        oversized[len++]=0;
        body=oversized;
    }
    if(!transmit_all(&source,hdr,hlen)||!transmit_all(&source,body,len)||shutdown(u,HALFCLOSE)!=0)goto done;
    enum Verdict v=pull_http(&gate,&up,PNG,digest,hash);
    int released=gate_release(&gate,http_sink,&down);
    if(shutdown(d,HALFCLOSE)!=0)goto done;
    for(;;){if(got==sizeof(received))goto done;
        int n=consumer.receive(consumer.ctx,received+got,sizeof(received)-got);
        if(n<0)goto done;
        if(n==0)break;
        got+=(U32)n;
    }
    if(good){U32 h=response_header(hdr,sizeof(png_fixture));
        ok=(v==ALLOW&&released&&got==h+sizeof(png_fixture)&&bytes_eq(received,hdr,h)&&bytes_eq(received+h,png_fixture,sizeof(png_fixture)));
        if(ok){net_allow++;
            net_bytes+=sizeof(png_fixture);
        }}
    else {ok=(v!=ALLOW&&!released&&got==0);
        if(ok)net_deny++;
    }
    done:cleanup_sock(&u);
    cleanup_sock(&g);
    cleanup_sock(&d);
    cleanup_sock(&r);
    return ok;
}
static void network_suite(HashFn hash){if(!net_start()){net_fail++;
        return;
    }for(int i=0;i<6;i++){if(scenario(hash,i))net_pass++;
        else net_fail++;
    }net_stop();
}
#endif
