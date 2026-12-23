#include "reference_fixture.h"
#include "receipt.h"
#include "tcp_receipt.h"
static Receipt receipt;
static int receipt_active(void){return game_closed();}
static void reference_mode(const U16*title){
    shadow_suite();
    rp_selftest();
    if(shadow_fail||rp_self_bad||!dds_profile_selftest()){MessageBoxW(0,W("Самотест TGA или DEFLATE не пройден. Сетевой тест отменён."),title,0x10);
        return;
    }
    if(!game_closed()){MessageBoxW(0,W("Сначала закройте SC2. Игра не запускается."),title,0x10);
        return;
    }
    if(MessageBoxW(0,W("Проверим три контрольных превью на CDN?\r\nИзолированный ПК, до 3 HTTPS-запросов, 4 МиБ на ответ, проверка выдачи через локальный TCP, без передачи игре. AMSI может использовать облако. Игра не запускается."),title,0x124)!=6)return;
    raster_enabled=1;
    pos=0;
    msg[0]=0;
    add(W("Чирик с CDN.\r\nСамотест нового TGA: "));
    num(shadow_ok);
    add(W("/22; ошибок: "));
    num(shadow_fail);
    add(W("\r\nСамотест DEFLATE: "));
    num(rp_self_ok);
    add(W("/8; ошибок: "));
    num(rp_self_bad);
    add(W("\r\n"));
    const U16*types[]={W("DDS"),W("TGA"),W("PNG")};
    const U16*magic[]={W("не проверено"),W("MZ"),W("ELF"),W("MSCF"),W("MPQ"),W("PNG"),W("DDS"),W("другое"),W("TGA"),W("JPEG")};
    for(U32 i=0;i<3;i++){
        if(!game_closed()){add(W("\r\nИгра запущена — тест остановлен."));
            break;
        }
        Candidate can;
        add(W("\r\n"));
        add(types[i]);
        add(W(" из кеш-аудита: "));
        num(ref_size[i]);
        add(W(" байт"));
        if(!ref_candidate(ref_ids[i],&can)){add(W("\r\nID отклонён, запроса нет.\r\n"));
            continue;
        }
        receipt.used=0;
        LazyReceipt tcp={.out=&receipt};
        Channel down={0,lazy_receipt_send,&tcp};
        quarantine_run(&can,&down,receipt_active);
        int closed=lazy_receipt_close(&tcp);
        int verified=closed&&q_delivery==1&&receipt_verify(&receipt,can.digest,ref_size[i],hash);
        U32 emitted=receipt.used;
        wipe(&receipt,sizeof(receipt));
        wipe(&can,sizeof(can));
        add(W("\r\nHTTP: "));
        num(q_http);
        add(W("; стадия: "));
        num(q_stage);
        add(W("; получено: "));
        num(q_size);
        add(W("\r\nSHA-256 = ID: "));
        add(q_hash==1?W("да"):q_hash==2?W("нет"):W("не проверено"));
        add(W("; размер = аудит: "));
        add(q_stage>=10&&q_size==ref_size[i]?W("да"):q_stage>=10?W("нет"):W("не проверено"));
        add(W("\r\nAMSI: "));
        add(q_amsi==1?W("не обнаружено"):q_amsi==2?W("нечистый вердикт"):W("нет вердикта"));
        add(W("; IOC: "));
        num(q_ioc);
        add(W("\r\nСигнатура: "));
        add(magic[q_magic]);
        add(W("; структура: "));
        add(q_structure==ALLOW?W("допустимое подмножество"):q_structure==0?W("не проверено"):W("не соответствует строгому подмножеству"));
        if(q_stage!=12){add(W("; код: "));
            num(q_error);
        }if(q_profile.kind){add(W("\r\nРазмеры: "));
            num(q_profile.w);
            add(W("×"));
            num(q_profile.h);
            add(W("; флаги метаданных: "));
            num(q_profile.issues);
        }
        if(q_magic==8){const U16*reasons[]={W("нет вердикта"),W("точное совпадение профиля 225×150"),W("нет совпадения SHA-256"),W("IOC"),W("AMSI"),W("размер"),W("заголовок"),W("указатели footer"),W("сигнатура footer")};
            add(W("\r\nНовый TGA (только теневой вердикт): "));
            add(reasons[q_shadow]);
        }
        if(q_magic==5){
            const U16*rr[]={W("не запущен"),W("поток соответствует ожидаемому растру"),W("контейнер вне подмножества"),W("zlib заголовок"),W("таблица Хаффмана"),W("поток DEFLATE"),W("размер"),W("фильтр строки"),W("Adler-32"),W("лимит")};
            add(W("\r\nРастр (эксперимент): "));
            add(rr[q_raster]);
            add(W("; байт: "));
            num(q_raster_bytes);
            add(W("/1920600"));
            add(W("\r\nICC: "));
            add(q_icc?W("присутствует, не валидирован"):W("не подтверждён"));
            add(W("; оригинал удержан."));
        }
        add(W("\r\nТестовый получатель: "));
        add(verified?W("TCP OK: тело и SHA-256 совпали"):(emitted||q_delivery||!closed)?W("ОШИБКА: выдача не подтверждена"):W("ничего не передано"));
        add(W("; байт с HTTP: "));num(emitted);
        add(W("\r\n"));
        if(q_ioc||q_amsi==2||q_magic==1||q_magic==2||q_magic==3){add(W("\r\nОбнаружен подозрительный признак; остальные запросы отменены."));
            break;
        }
    }
    raster_enabled=0;
    add(W("\r\nПередано игре: 0 байт. Буфер очищен."));
    MessageBoxW(0,msg,title,0x40);
}
