#ifndef DDS_PROFILE_H
#define DDS_PROFILE_H
enum DdsReason {DDS_OK,DDS_HEADER,DDS_FLAGS,DDS_DIM,DDS_FOURCC,DDS_RESERVED,DDS_MIPS,DDS_LENGTH,DDS_REASON_COUNT};
static enum DdsReason dds_profile_check(const U8*b,U32 n){
    if(!b||n<128||n>CAP||le32(b)!=0x20534444u||le32(b+4)!=124||le32(b+76)!=32)return DDS_HEADER;
    U32 flags=le32(b+8),w=le32(b+16),h=le32(b+12),m=le32(b+28),caps=le32(b+108);
    int legacy=flags==0x1007u&&w==512&&h==512&&le32(b+84)==0x35545844u&&le32(b+20)==0&&m==0&&caps==0x1000u;
    if((!legacy&&(flags&~0x20000u)!=0x81007u)||le32(b+24)||le32(b+80)!=4)return DDS_FLAGS;
    if(!w||!h||w>DIM_LIMIT||h>DIM_LIMIT)return DDS_DIM;
    U32 fourcc=le32(b+84),block=fourcc==0x31545844u?8:fourcc==0x33545844u||fourcc==0x35545844u?16:0;
    if(!block)return DDS_FOURCC;
    for(U32 i=32;i<76;i++)if(b[i])return DDS_RESERVED;
    for(U32 i=88;i<108;i++)if(b[i])return DDS_RESERVED;
    for(U32 i=112;i<128;i++)if(b[i])return DDS_RESERVED;
    if(flags&0x20000u){if(m<2||m>12||caps!=0x401008u)return DDS_MIPS;}
    else{if(m>1||caps!=0x1000u)return DDS_MIPS;m=1;}
    U64 total=0;
    for(U32 i=0;i<m;i++){
        U64 level=(U64)((w+3)/4)*((h+3)/4)*block;
        if(!i&&!legacy&&level!=le32(b+20))return DDS_LENGTH;
        total+=level;
        if(total>CAP-128)return DDS_LENGTH;
        if(i+1<m&&w==1&&h==1)return DDS_MIPS;
        if(w>1)w/=2;
        if(h>1)h/=2;
    }
    return total+128==n?DDS_OK:DDS_LENGTH;
}
static int dds_profile_selftest(void){
    U8 b[184]={0};
    b[0]='D';b[1]='D';b[2]='S';b[3]=' ';b[4]=124;
    b[8]=7;b[9]=16;b[10]=8;b[12]=8;b[16]=8;b[20]=32;b[76]=32;b[80]=4;
    b[84]='D';b[85]='X';b[86]='T';b[87]='1';b[109]=16;
    if(dds_profile_check(b,160)!=DDS_OK||dds_profile_check(b,159)!=DDS_LENGTH)return 0;
    b[10]=10;b[28]=4;b[108]=8;b[110]=64;
    if(dds_profile_check(b,184)!=DDS_OK)return 0;
    b[28]=5;
    return dds_profile_check(b,184)==DDS_MIPS;
}
#endif
