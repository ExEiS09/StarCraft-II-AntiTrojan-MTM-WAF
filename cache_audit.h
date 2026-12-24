#include "cache_core.h"
typedef struct {U32 attr,creation[2],access[2],write[2],high,low,res0,res1;U16 name[260],alt[14];} CacheFind;
typedef struct {U32 attr,creation[2],access[2],write[2],serial,high,low,links,index_high,index_low;} CacheInfo;
_Static_assert(sizeof(CacheFind)==592,"WIN32_FIND_DATAW");
_Static_assert(sizeof(CacheInfo)==52,"BY_HANDLE_FILE_INFORMATION");
extern U32 GetEnvironmentVariableW(const U16*,U16*,U32),GetSystemDirectoryW(U16*,U32);
extern HANDLE FindFirstFileW(const U16*,CacheFind*);
extern int FindNextFileW(HANDLE,CacheFind*),FindClose(HANDLE);
extern HANDLE CreateFileW(const U16*,U32,U32,void*,U32,U32,HANDLE);
extern int ReadFile(HANDLE,void*,U32,U32*,void*),GetFileInformationByHandle(HANDLE,CacheInfo*);
static U16 cache_path[1024],cache_base[1024];
static U8 cache_buf[CAP];
#define CA_META_CAP (1024u*1024u)
#define CA_EXTRA_CAP (256ULL*1024*1024)
#define CA_SAMPLE_LIMIT 16u
extern int AllocConsole(void),FreeConsole(void),WriteConsoleW(HANDLE,const U16*,U32,U32*,void*);
extern HANDLE GetStdHandle(U32);
static HANDLE ca_console;
static U32 ca_console_owned,ca_png_samples,ca_png_valid,ca_png_icc,ca_dds_samples,ca_dds_valid;
static U32 ca_files,ca_roots,ca_missing,ca_errors,ca_skips,ca_limits,ca_flags[5],ca_alerts,ca_wows,ca_wows_nonempty,ca_wows_min,ca_wows_max,ca_wows_sign[4],ca_ref,ca_ref_partial,ca_hashes;
static U64 ca_extra;
static U32 ca_post,ca_summary_enabled,ca_summary_tried,ca_summary_hash,ca_summary_zlib,ca_summary_shapes[GS_REASON_COUNT],ca_summary_skipped,ca_summary_nodes,ca_summary_depth,ca_summary_roots,ca_summary_tags,ca_summary_blob,ca_summary_header_mask;
static U8 ca_summary_header[16];
static void ca_summary_inspect(const U16*name,const U8*b,U32 n){
    if(length(name)!=69||!suffix(name,W(".s2gs")))return;
    U8 expected[32],actual[32];
    for(U32 j=0;j<32;j++){
        U16 a=name[j*2],z=name[j*2+1];
        if(a>127||z>127||!hexlower((U8)a)||!hexlower((U8)z))return;
        expected[j]=(U8)((hexval((char)a)<<4)|hexval((char)z));
    }
    int ok=hash(b,n,actual)&&bytes_eq(expected,actual,32)&&!ioc_digest(actual);
    wipe(expected,32);wipe(actual,32);if(!ok)return;
    ca_summary_hash++;
    SummaryProbe p=summary_probe(b,n);
    if(p.result[1]!=R_MATCH)return;
    if(!ca_summary_zlib){ca_summary_header_mask=65535;for(U32 j=0;j<16;j++)ca_summary_header[j]=b[j];}
    else for(U32 j=0;j<16;j++)if(ca_summary_header[j]!=b[j])ca_summary_header_mask&=~(1u<<j);
    ca_summary_zlib++;
    if(p.shape.result<GS_REASON_COUNT)ca_summary_shapes[p.shape.result]++;
    if(p.shape.nodes>ca_summary_nodes)ca_summary_nodes=p.shape.nodes;
    if(p.shape.depth>ca_summary_depth)ca_summary_depth=p.shape.depth;
    if(p.shape.roots>ca_summary_roots)ca_summary_roots=p.shape.roots;
    if(p.shape.blob_max>ca_summary_blob)ca_summary_blob=p.shape.blob_max;
    ca_summary_tags|=p.shape.tags;
}
static void ca_summary_report(void){
    add(W("\r\n\r\nGame Summary — локальный профиль"));
    add(W("\r\nФайлов / образцов / не взято: "));num(summary_cache_count);add(W(" / "));num(ca_summary_tried);add(W(" / "));num(ca_summary_skipped);
    add(W("\r\nХеш = ID, без известного IOC / zlib +16 OK: "));num(ca_summary_hash);add(W(" / "));num(ca_summary_zlib);
    add(W("\r\nОбход OK / обрыв / тег / число / лимит / пусто: "));
    for(U32 j=GS_OK;j<GS_REASON_COUNT;j++){if(j>GS_OK)add(W(" / "));num(ca_summary_shapes[j]);}
    add(W("\r\nМакс. корней / узлов / глубина: "));num(ca_summary_roots);add(W(" / "));num(ca_summary_nodes);add(W(" / "));num(ca_summary_depth);
    add(W("\r\nМаска тегов / max blob: "));num(ca_summary_tags);add(W(" / "));num(ca_summary_blob);
    add(W("\r\nПостоянные позиции заголовка (маска): "));num(ca_summary_header_mask);
    add(W("\r\nЗначения полей не выводятся, смысл не проверен. Игра не запущена."));
    wipe(ca_summary_header,sizeof(ca_summary_header));
}
static U8 ca_icc_base[ICC_CAP];
static U32 ca_icc_base_n,ca_icc_results[ICC_REASON_COUNT],ca_dds_results[DDS_REASON_COUNT];
static U32 ca_dds_first[7];
static U32 ca_test_tried,ca_test_ok,ca_test_fail,ca_test_scan,ca_test_enabled,ca_tcp_ok;
static int ca_test_receipt(const U16*name,const U8*b,U32 n,U32 magic,U32 structure){
    ca_test_tried++;
    if(length(name)!=69||!suffix(name,W(".s2mv")))return 0;
    Candidate c={0};
    c.path[0]='/';
    for(U32 i=0;i<64;i++){
        if(name[i]>127||!hexlower((U8)name[i]))return 0;
        c.path[i+1]=name[i];
    }
    for(U32 i=0;i<5;i++)c.path[65+i]=name[64+i];
    for(U32 i=0;i<32;i++)c.digest[i]=(U8)((hexval((char)name[2*i])<<4)|hexval((char)name[2*i+1]));
    U8 digest[32];
    U32 digest_ok=hash(b,n,digest)&&bytes_eq(digest,c.digest,32);
    U32 ioc=ioc_digest(c.digest)||(digest_ok&&ioc_digest(digest));
    if(!digest_ok||ioc||!ca_test_scan)return 0;
    U32 amsi=scan_amsi(b,n)?1:2;
    enum LiveDecision v=live_decision(&c,1,digest_ok,ioc,amsi,magic,structure,SH_NOT_RUN);
    int ok=v==LIVE_ALLOW&&tcp_receipt_deliver(&receipt,v,b,n,c.digest,hash);
    wipe(&receipt,sizeof(receipt));wipe(digest,32);wipe(&c,sizeof(c));
    return ok;
}
static void ca_progress(void){
    if(!ca_console||ca_console==(HANDLE)-1)return;
    pos=0;msg[0]=0;add(W("Проверено файлов: "));num(ca_files);add(W(" | Метаданных: "));num(ca_ref);add(W("\r\n"));
    U32 written=0;WriteConsoleW(ca_console,msg,pos,&written,0);
}

static int ca_append(const U16*s){
    U32 n=length(cache_path),m=length(s);
    if(n+m>=1024)return 0;
    for(U32 i=0;i<=m;i++)cache_path[n+i]=s[i];
    return 1;
}
static void ca_load_icc(void){
    U32 n=GetSystemDirectoryW(cache_path,1024);
    if(!n||n>=1024||!ca_append(W("\\spool\\drivers\\color\\sRGB Color Space Profile.icm")))return;
    HANDLE h=CreateFileW(cache_path,0x80000000u,7,0,3,0x00200000u,0);
    if(h==(HANDLE)-1)return;
    CacheInfo info;U32 got=0;
    if(GetFileInformationByHandle(h,&info)&&!(info.attr&0x410)&&!info.high&&info.low>=132&&info.low<=ICC_CAP&&
       ReadFile(h,ca_icc_base,info.low,&got,0)&&got==info.low&&icc_header(ca_icc_base,got))ca_icc_base_n=got;
    CloseHandle(h);
}
static int ca_stopped(void){return ca_files>=100000||ca_extra>=CA_EXTRA_CAP;}
static void ca_record(U32 flags){
    if(flags)ca_alerts++;
    for(U32 i=0;i<5;i++)if(flags&(1u<<i))ca_flags[i]++;
}
static void ca_file(const CacheFind*f){
    ca_files++;if(ca_files%1000==0)ca_progress();
    U64 size=((U64)f->high<<32)|f->low;
    U32 flags=cache_header_flags(f->name,size,cache_buf,0);
    if(suffix(f->name,W(".s2mv"))){if(ca_post)cache_preview_after++;else cache_preview_before++;}
    int gs=suffix(f->name,W(".s2gs"));
    if(gs)summary_cache_count++;
    int wows=suffix(f->name,W(".wows"));
    int meta=suffix(f->name,W(".s2mh"))||suffix(f->name,W(".s2ml"));
    if(wows)ca_wows++;
    if(!size){ca_record(flags);return;}
    HANDLE h=CreateFileW(cache_path,0x80000000u,7,0,3,0x00200000u,0);
    if(h==(HANDLE)-1){ca_errors++;ca_record(flags);return;}
    CacheInfo info;
    if(!GetFileInformationByHandle(h,&info)||(info.attr&0x410)||size!=(((U64)info.high<<32)|info.low)){
        ca_errors++;CloseHandle(h);ca_record(flags);return;
    }
    U32 want=size<128?(U32)size:128,got=0;
    if(meta||size==21504){
        want=size<CA_META_CAP?(U32)size:CA_META_CAP;
        if(ca_extra+want>CA_EXTRA_CAP){want=size<128?(U32)size:128;ca_limits++;}
        else ca_extra+=want;
    }
    if(!ReadFile(h,cache_buf,want,&got,0)||got!=want){ca_errors++;CloseHandle(h);ca_record(flags);return;}
    if(ca_summary_enabled&&!ca_post&&suffix(f->name,W(".s2mv"))&&size<=CAP&&got>=4&&size>=got){
        int png=cache_buf[0]==137&&cache_buf[1]=='P'&&cache_buf[2]=='N'&&cache_buf[3]=='G';
        int dds=bytes_eq(cache_buf,(const U8*)"DDS ",4);
        if(((png&&ca_png_samples<CA_SAMPLE_LIMIT)||(dds&&ca_dds_samples<CA_SAMPLE_LIMIT))&&ca_extra+size-got<=CA_EXTRA_CAP){
            U32 rest=(U32)size-got,extra=0;
            ca_extra+=rest;
            if(!rest||(ReadFile(h,cache_buf+got,rest,&extra,0)&&extra==rest)){
                if(png){
                    ca_png_samples++;
                    U32 icc=0;
                    enum RasterResult raster=rp_png(cache_buf,(U32)size,&icc);
                    if(raster==R_MATCH&&icc){ca_png_icc++;ca_icc_results[icc_probe(cache_buf,(U32)size,ca_icc_base_n?ca_icc_base:0,ca_icc_base_n)]++;}
                    if(rp_png_admit(cache_buf,(U32)size,raster,icc))ca_png_valid++;
                }else{
                    ca_dds_samples++;
                    enum DdsReason result=dds_profile_check(cache_buf,(U32)size);
                    ca_dds_results[result]++;
                    if(result==DDS_OK){
                        ca_dds_valid++;
                        if(ca_test_enabled&&ca_test_tried<4){
                            if(ca_test_receipt(f->name,cache_buf,(U32)size,6,ALLOW))ca_test_ok++;
                            else ca_test_fail++;
                        }
                    }
                    if(ca_dds_samples==1&&size>=128){
                        const U32 offsets[]={16,12,8,84,20,28,108};
                        for(U32 i=0;i<7;i++)ca_dds_first[i]=le32(cache_buf+offsets[i]);
                    }
                }
            }else ca_errors++;
        }
    }
    if(gs&&ca_summary_enabled&&!ca_post){
        if(ca_summary_tried<64&&size<=CAP&&size>=got&&ca_extra+size-got<=CA_EXTRA_CAP){
            U32 rest=(U32)size-got,extra=0;ca_summary_tried++;ca_extra+=rest;
            if(!rest||(ReadFile(h,cache_buf+got,rest,&extra,0)&&extra==rest))ca_summary_inspect(f->name,cache_buf,(U32)size);
            else ca_errors++;
        }else ca_summary_skipped++;
    }
    CloseHandle(h);
    if(gs){if(summary_zheader(cache_buf,got,0))summary_cache_z0++;if(summary_zheader(cache_buf,got,16))summary_cache_z16++;}
    flags|=cache_header_flags(f->name,size,cache_buf,got);
    if(meta){ca_ref++;if(got!=size)ca_ref_partial++;if(cache_ref_ioc(cache_buf,got))flags|=CACHE_IOC_BODY;
    }
    if(size==21504&&got==size){
        U8 digest[32];if(hash(cache_buf,got,digest)){ca_hashes++;if(ioc_digest(digest))flags|=CACHE_IOC_BODY;}else ca_errors++;
        wipe(digest,32);
    }
    if(wows){
        ca_wows_nonempty++;
        U32 v=size>0xffffffffu?0xffffffffu:(U32)size;
        if(!ca_wows_min||v<ca_wows_min)ca_wows_min=v;
        if(v>ca_wows_max)ca_wows_max=v;
        U32 k=got>=4&&bytes_eq(cache_buf,(const U8*)"MPQ\x1a",4)?1:got>=2&&cache_buf[0]=='M'&&cache_buf[1]=='Z'?2:got>=1&&cache_buf[0]=='{'?3:0;
        ca_wows_sign[k]++;
    }
    ca_record(flags);
}
static void ca_walk(U32 depth){
    if(depth>24||ca_stopped()){ca_limits++;return;}
    U32 base=length(cache_path);
    if(!ca_append(W("\\*"))){ca_limits++;return;}
    CacheFind f;HANDLE h=FindFirstFileW(cache_path,&f);cache_path[base]=0;
    if(h==(HANDLE)-1){if(GetLastError()!=2)ca_errors++;return;}
    do{
        if(equal_i(f.name,W("."))||equal_i(f.name,W("..")))continue;
        if(f.attr&0x400){ca_skips++;continue;}
        if(!ca_append(W("\\"))||!ca_append(f.name)){cache_path[base]=0;ca_limits++;continue;}
        if(f.attr&16)ca_walk(depth+1);else ca_file(&f);
        cache_path[base]=0;
        if(ca_stopped()){ca_limits++;break;}
    }while(FindNextFileW(h,&f));
    if(!ca_stopped()&&GetLastError()!=18)ca_errors++;
    FindClose(h);
}
static void ca_root(const U16*var){
    U32 n=GetEnvironmentVariableW(var,cache_base,1024);
    if(!n||n>=1024){ca_missing+=2;return;}
    const U16*roots[]={W("\\Blizzard Entertainment\\Battle.net\\Cache"),W("\\BlizzardEntertainment\\Battle.net\\Cache")};
    for(U32 i=0;i<2&&!ca_stopped();i++){
        cache_path[0]=0;if(!ca_append(cache_base)||!ca_append(roots[i])){ca_limits++;continue;}
        U32 a=GetFileAttributesW(cache_path);
        if(a==0xffffffffu){U32 e=GetLastError();if(e==2||e==3)ca_missing++;else ca_errors++;continue;}
        if(!(a&16)||(a&0x400)){ca_skips++;continue;}
        ca_roots++;ca_walk(0);
    }
}
static void ca_line(const U16*label,U32 n){add(label);num(n);add(W("\r\n"));}
static int cache_scan(const U16*title,int launch){
    if(!game_closed()){MessageBoxW(0,W("Закройте SC2 перед проверкой кеша."),title,0x10);return 0;}
    ca_summary_enabled=!launch;
    ca_tcp_ok=tcp_receipt_selftest(&receipt,hash);
    ca_test_enabled=ca_tcp_ok&&!launch;ca_test_scan=start_amsi()&&scan_amsi(png_fixture,sizeof(png_fixture));
    ca_console_owned=AllocConsole()!=0;
    if(ca_console_owned){ca_console=GetStdHandle((U32)-11);ca_progress();}
    U64 start=GetTickCount64();
    ca_load_icc();
    ca_root(W("ProgramData"));ca_root(W("LOCALAPPDATA"));
    stop_amsi();
    wipe(cache_buf,sizeof(cache_buf));wipe(ca_icc_base,sizeof(ca_icc_base));
    ca_progress();if(ca_console_owned)FreeConsole();ca_console=0;
    int ok=cache_gate_ok(ca_roots,ca_alerts,ca_errors,ca_skips,ca_limits,ca_ref_partial);
    ok=ok&&ca_tcp_ok&&ca_test_scan&&!ca_test_fail;
    if(launch&&ok)return 1;
    pos=0;msg[0]=0;add(launch?W("Запуск отменён: аудит не пройден.\r\n"):W("Аудит кеша — локальная диагностика.\r\n"));
    ca_line(W("Каталогов: "),ca_roots);ca_line(W("Файлов: "),ca_files);
    ca_line(W("Файлов с признаками для проверки: "),ca_alerts);
    ca_line(W("IOC в имени: "),ca_flags[0]);ca_line(W("MZ / ELF / CAB: "),ca_flags[1]);ca_line(W("Превью больше 4 МиБ: "),ca_flags[2]);ca_line(W("Необычный заголовок превью: "),ca_flags[3]);ca_line(W("IOC в содержимом: "),ca_flags[4]);
    ca_line(W("Метаданных проверено: "),ca_ref);ca_line(W("Частично: "),ca_ref_partial);ca_line(W("SHA-256 файлов 21504 байт: "),ca_hashes);
    add(W("PNG: образцов / допустимый растр без ICC / растр с ICC: "));num(ca_png_samples);add(W(" / "));num(ca_png_valid);add(W(" / "));num(ca_png_icc);add(W("\r\n"));
    add(W("DDS: образцов / строгий профиль: "));num(ca_dds_samples);add(W(" / "));num(ca_dds_valid);add(W("\r\n"));
    {add(W("TCP самотест (выдача / блок): "));add(ca_tcp_ok?W("OK"):W("ошибка"));add(W("\r\n"));add(W("DDS через TCP OK / отказ: "));num(ca_test_ok);add(W(" / "));num(ca_test_fail);add(W("; AMSI: "));add(ca_test_scan?W("OK"):W("недоступен"));add(W("\r\n"));}
    add(W("ICC — системный эталон: "));add(ca_icc_base_n?W("есть"):W("нет"));add(W("\r\n"));
    add(W("ICC совпадает / другой / нет эталона / структура / zlib: "));
    for(U32 i=ICC_MATCH;i<ICC_REASON_COUNT;i++){if(i!=ICC_MATCH)add(W(" / "));num(ca_icc_results[i]);}add(W("\r\n"));
    add(W("DDS — причины отказа (заголовок / флаги / размер / формат / резерв / mip / длина): "));
    for(U32 i=1;i<DDS_REASON_COUNT;i++){if(i>1)add(W(" / "));num(ca_dds_results[i]);}add(W("\r\n"));
    if(ca_dds_samples){add(W("Первый DDS W/H/flags/FourCC/pitch/mips/caps: "));for(U32 i=0;i<7;i++){if(i)add(W(" / "));num(ca_dds_first[i]);}add(W("\r\n"));}
    ca_line(W(".s2mv уже в кеше: "),cache_preview_before);
    ca_line(W(".s2gs всего: "),summary_cache_count);
    add(W("Возможный zlib +0 / +16: "));num(summary_cache_z0);add(W(" / "));num(summary_cache_z16);add(W("\r\n"));
    ca_line(W(".wows всего: "),ca_wows);ca_line(W(".wows непустых: "),ca_wows_nonempty);
    if(ca_wows_nonempty){add(W("Размеры .wows, min/max: "));num(ca_wows_min);add(W(" / "));num(ca_wows_max);add(W("\r\nПризнаки: прочее / MPQ / MZ / JSON-подобный: "));for(U32 i=0;i<4;i++){if(i)add(W(" / "));num(ca_wows_sign[i]);}add(W("\r\n"));}
    ca_line(W("Ошибки: "),ca_errors);ca_line(W("Пропуски: "),ca_skips);ca_line(W("Лимиты: "),ca_limits);ca_line(W("Пути отсутствуют: "),ca_missing);
    ca_line(W("Секунд: "),(U32)((GetTickCount64()-start)/1000));
    add(W("Это не полное антивирусное сканирование и не гарантия безопасного кеша."));
    if(!launch)ca_summary_report();
    if(ui_open(3,msg)<0)MessageBoxW(0,msg,title,ok?0x40:0x30);
    return ok;
}
static void cache_audit(const U16*title){(void)cache_scan(title,0);}
static int cache_launch_gate(const U16*title){return cache_scan(title,1);}


static U32 post_done,post_ok,post_roots,post_files,post_alerts,post_errors,post_gaps;
static void cache_postflight(void){
    if(!game_closed())return;
    U32 expected_roots=ca_roots;
    ca_post=1;
    ca_files=ca_roots=ca_missing=ca_errors=ca_skips=ca_limits=ca_alerts=ca_ref=ca_ref_partial=ca_hashes=0;
    ca_wows=ca_wows_nonempty=ca_wows_min=ca_wows_max=0;ca_extra=0;
    summary_cache_count=summary_cache_z0=summary_cache_z16=0;
    for(U32 i=0;i<5;i++)ca_flags[i]=0;
    for(U32 i=0;i<4;i++)ca_wows_sign[i]=0;
    ca_root(W("ProgramData"));ca_root(W("LOCALAPPDATA"));
    wipe(cache_buf,sizeof(cache_buf));
    cache_preview_post_valid=1;post_done=1;post_roots=ca_roots;post_files=ca_files;post_alerts=ca_alerts;post_errors=ca_errors;
    post_gaps=ca_skips+ca_limits+ca_ref_partial+(ca_roots!=expected_roots);
    post_ok=ca_roots==expected_roots&&cache_gate_ok(ca_roots,ca_alerts,ca_errors,ca_skips,ca_limits,ca_ref_partial);
    ca_post=0;
}
static void cache_postflight_report(void){
    add(W("\r\nАудит после выхода: "));
    if(!post_done){add(W("не выполнен (SC2 открыт/не проверен)"));return;}
    add(post_ok?W("без известных признаков"):W("требуется проверка"));
    add(W("\r\nКаталоги / файлы / тревоги / ошибки / пропуски: "));
    num(post_roots);add(W(" / "));num(post_files);add(W(" / "));num(post_alerts);add(W(" / "));num(post_errors);add(W(" / "));num(post_gaps);
}
