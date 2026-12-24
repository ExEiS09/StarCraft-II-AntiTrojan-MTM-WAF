/* Simple native Windows UI. Only the main thread runs UI message loops. */
typedef long long UiL;
typedef struct {U32 style; UiL (*proc)(HANDLE,U32,U64,UiL); int cls_extra,win_extra; HANDLE inst,icon,cursor,brush; const U16 *menu,*name;} UiClass;
typedef struct {HANDLE hwnd; U32 message; U64 wp; UiL lp; U32 time; int x,y; U32 private_;} UiMessage;
_Static_assert(sizeof(UiClass)==72 && sizeof(UiMessage)==48,"Win64 UI ABI");
extern HANDLE GetModuleHandleW(const U16*);
extern U16 RegisterClassW(const UiClass*);
extern HANDLE CreateWindowExW(U32,const U16*,const U16*,U32,int,int,int,int,HANDLE,HANDLE,HANDLE,void*);
extern UiL DefWindowProcW(HANDLE,U32,U64,UiL),DispatchMessageW(const UiMessage*),SendMessageW(HANDLE,U32,U64,UiL);
extern int DestroyWindow(HANDLE),GetMessageW(UiMessage*,HANDLE,U32,U32),TranslateMessage(const UiMessage*),ShowWindow(HANDLE,int),UpdateWindow(HANDLE),SetWindowTextW(HANDLE,const U16*),EnableWindow(HANDLE,int);
extern U64 SetTimer(HANDLE,U64,U32,void*);
extern int KillTimer(HANDLE,U64),IsDialogMessageW(HANDLE,UiMessage*);
extern HANDLE GetStockObject(int),LoadCursorW(HANDLE,const U16*);
static HANDLE ui_inst,ui_win,ui_status,ui_edit,ui_button;
static int ui_kind,ui_result,ui_done,ui_pending,ui_alerted,ui_alert_busy;
static const U16 *ui_report_text;
static int ui_session_active(void);
static int ui_session_closed(void);
static void ui_mark_error(void);
static HANDLE ui_control(const U16 *cls,const U16 *txt,U32 style,int x,int y,int w,int h,int id){
    HANDLE c=CreateWindowExW(0,cls,txt,0x50000000u|style,x,y,w,h,ui_win,(HANDLE)(U64)id,ui_inst,0);
    if(c)SendMessageW(c,0x30,(U64)GetStockObject(17),1);
    return c;
}
static HANDLE ui_label(const U16 *txt,int x,int y,int w,int h){return ui_control(W("STATIC"),txt,0,x,y,w,h,0);}
static HANDLE ui_btn(const U16 *txt,int x,int y,int w,int h,int id){return ui_control(W("BUTTON"),txt,0x10000,x,y,w,h,id);}
static void ui_tick(void){
    if(ui_kind!=2||ui_alert_busy)return;
    int active=ui_session_active();
    if(!active){
        if(!ui_alerted){ui_alerted=1;ui_alert_busy=1;MessageBoxW(ui_win,W("Прокси остановлен или WFP helper недоступен. Закройте SC2 и Battle.net. Не продолжайте игру."),W("TheSep Guard — сеанс прерван"),0x41010);ui_alert_busy=0;}
        SetWindowTextW(ui_status,W("Прокси остановлен или WFP helper недоступен.\r\nЗакройте SC2 и Battle.net. Не продолжайте игру."));
        if(!ui_pending){ui_pending=1;EnableWindow(ui_button,0);}
    }
    if(ui_pending&&ui_session_closed()){ui_result=1;DestroyWindow(ui_win);}
}
static UiL ui_proc(HANDLE hwnd,U32 m,U64 wp,UiL lp){
    if(m==0x111){
        int id=(int)(wp&65535);
        if(ui_kind==1&&id>=101&&id<=105){ui_result=id-100;DestroyWindow(hwnd);return 0;}
        if(ui_kind==2&&id==202&&!ui_pending){ui_mark_error();SetWindowTextW(ui_status,W("Отметка ошибки сохранена. Закройте SC2 и Battle.net, затем завершите сеанс."));return 0;}
        if(ui_kind==2&&id==201){
            ui_pending=1;EnableWindow(ui_button,0);
            SetWindowTextW(ui_status,W("Закройте SC2 и Battle.net.\r\nПосле закрытия SC2 сформируем отчёт."));
            ui_tick();return 0;
        }
        if(ui_kind==3&&id==301){SendMessageW(ui_edit,0xB1,0,-1);SendMessageW(ui_edit,0x301,0,0);return 0;}
        if(ui_kind==3&&id==302){DestroyWindow(hwnd);return 0;}
    }
    if(m==0x10){
        if(ui_kind==2){ui_pending=1;EnableWindow(ui_button,0);SetWindowTextW(ui_status,W("Закройте SC2 и Battle.net. Ожидаем закрытия SC2."));ui_tick();}
        else DestroyWindow(hwnd);
        return 0;
    }
    if(m==0x113){ui_tick();return 0;}
    if(m==2){KillTimer(hwnd,1);ui_done=1;return 0;}
    return DefWindowProcW(hwnd,m,wp,lp);
}
static int ui_open(int kind,const U16 *report){
    ui_kind=kind;ui_result=0;ui_done=0;ui_pending=0;ui_alerted=0;ui_alert_busy=0;ui_report_text=report;
    if(!ui_inst){
        ui_inst=GetModuleHandleW(0);
        UiClass c={0};c.proc=ui_proc;c.inst=ui_inst;c.cursor=LoadCursorW(0,(const U16*)32512);c.brush=(HANDLE)16;c.name=W("TheSepGuardWindow461");
        if(!ui_inst||!RegisterClassW(&c)){ui_inst=0;return -1;}
    }
    int width=kind==3?690:580,height=kind==3?620:kind==2?380:420;
    ui_win=CreateWindowExW(0,W("TheSepGuardWindow461"),W("TheSep Guard v0.46.1 Alpha"),0x00CA0000u,(int)0x80000000u,(int)0x80000000u,width,height,0,0,ui_inst,0);
    if(!ui_win)return -1;
    int ok=1;
    if(kind==1){
        ok=!!ui_label(W("TheSep Guard Alpha — выбор режима"),20,16,520,24);
        ok=!!ui_label(W("Рабочая альфа: история, Unranked и лобби Melee проверены.\r\nЗащита ещё тестируется; только выделенный ПК, Defender включён.\r\nЗакройте SC2 и Battle.net. Не открывайте публичную игротеку.\r\nAMSI может обращаться к облаку. Сеанс WFP — до 15 минут."),20,49,520,88)&&ok;
        ok=!!ui_btn(W("No Previews — без загрузки превью"),20,144,520,40,101)&&ok;
        ok=!!ui_btn(W("Checked Previews — с проверкой превью"),20,190,520,40,105)&&ok;
        ok=!!ui_label(W("Checked Previews: совместимость Melee подтверждена в тестах.\r\nДопустимые форматы проверяются; защита не является полной."),20,234,520,43)&&ok;
        ok=!!ui_btn(W("Аудит кеша"),20,286,168,33,102)&&ok;
        ok=!!ui_btn(W("Локальный самотест"),196,286,185,33,103)&&ok;
        ok=!!ui_btn(W("Выход"),389,286,151,33,104)&&ok;
    }else if(kind==2){
        ok=!!ui_label(checked_enabled?W("Alpha — Checked Previews"):W("Alpha — No Previews"),20,16,520,25);
        ui_status=ui_label(W("Фильтрация активна. Battle.net запущен.\r\nЗапустите SC2 через лаунчер."),20,52,520,55);
        ok=!!ui_status&&ok;
        ok=!!ui_label(checked_enabled?W("Превью проверяются перед передачей; до 8 попыток за сеанс.\r\nЛимит WFP — 15 минут. Альфа не является песочницей.\r\nНе открывайте публичную игротеку.\r\nПо окончании закройте SC2 и Battle.net."):W("Превью .s2mv не загружаются через прокси.\r\nСеанс WFP — до 15 минут с момента установки.\r\nЗащита ограничена; не открывайте публичную игротеку.\r\nПо окончании закройте SC2 и Battle.net."),20,115,520,82)&&ok;
        ok=!!ui_btn(W("Отметить ошибку игры (необязательно)"),20,202,520,31,202)&&ok;
        ui_button=ui_btn(W("Завершить сеанс и показать отчёт"),20,240,520,40,201);
        ok=!!ui_button&&ok;
        if(!SetTimer(ui_win,1,500,0))ok=0;
    }else{
        ok=!!ui_label(W("Отчёт Alpha — выделите текст или скопируйте целиком"),20,12,620,24);
        ui_edit=ui_control(W("EDIT"),ui_report_text,0x00A10844u,20,42,628,470,0);
        ok=!!ui_edit&&ok;
        ok=!!ui_btn(W("Копировать отчёт"),20,525,230,34,301)&&ok;
        ok=!!ui_btn(W("Закрыть"),468,525,180,34,302)&&ok;
    }
    if(!ok){DestroyWindow(ui_win);return -1;}
    ShowWindow(ui_win,1);UpdateWindow(ui_win);
    if(kind==2)ui_tick();
    UiMessage m;
    while(!ui_done){int r=GetMessageW(&m,0,0,0);if(r<=0){if(!ui_done)DestroyWindow(ui_win);return -1;}if(!IsDialogMessageW(ui_win,&m)){TranslateMessage(&m);DispatchMessageW(&m);}}
    return ui_result;
}
