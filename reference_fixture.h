#ifndef REFERENCE_FIXTURE_H
#define REFERENCE_FIXTURE_H
static const char *const ref_ids[]={
    "00af46e77280378b067517f47378600390c06f80c89d440043b362ad2cd5dacd",
    "02e98de2eeca1bc037d2ef80a511bc72537f7e3ddf194fdaa003cf5b58820814",
    "884374b1b2852256be51b76daecab34fba50930f3f966d43a7fc0561e5b85b97"
};
static const U32 ref_size[]={262272,135044,777151};
static int ref_candidate(const char*s,Candidate*out){
    for(U32 i=0;i<64;i++){if(!s[i]||!hexlower((U8)s[i]))return 0;
    }
    if(s[64])return 0;
    for(U32 i=0;i<32;i++)out->digest[i]=(U8)((hexval(s[2*i])<<4)|hexval(s[2*i+1]));
    out->path[0]='/';
    for(U32 i=0;i<64;i++)out->path[i+1]=(U16)s[i];
    const char*ext=".s2mv";
    for(U32 i=0;i<6;i++)out->path[65+i]=ext[i];
    return !ioc_digest(out->digest);
}

static int live_pinned(const Candidate*c){
    Candidate pin={0};
    return ref_candidate(ref_ids[1],&pin)&&bytes_eq(c->digest,pin.digest,32)&&c->path[65]=='.'&&c->path[66]=='s'&&c->path[67]=='2'&&c->path[68]=='m'&&c->path[69]=='v'&&!c->path[70];
}
#endif
