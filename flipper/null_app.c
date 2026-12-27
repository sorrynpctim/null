#include <furi.h>
#include <dialogs/dialogs.h>
#include <gui/gui.h>
#include <gui/view_port.h>
#include <storage/storage.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "flipper_crypto.h"
#include "null_fast.h"
#include "vault_io.h"

#define IDLE_MS 300000u
#define EVT_TIMEOUT (-1)
#define EVT_NONE (-2)
typedef enum {PageMenu,PageKeys,PagePassword,PageProgress} Page;
typedef struct {
    Page page;unsigned selection,row,col,mode,length,progress;
    bool has_key,unlocked,has_recovery;
    const char*title;const char*line;const char*detail;const char*hint;
} Screen;
typedef struct {
    Gui*gui;DialogsApp*dialogs;Storage*storage;ViewPort*viewport;
    FuriMutex*screen_mutex;FuriMutex*key_mutex;FuriMessageQueue*events;FuriTimer*timer;
    Screen screen;NullSession session;uint8_t recovery[NULL_KEY_FILE];bool has_key,has_recovery;
    uint32_t last_use,last_progress;unsigned yields;bool cancelled,creating;
} App;
static const char*chars[4][3]={
    {"qwertyuiop","asdfghjkl_","zxcvbnm012"},
    {"QWERTYUIOP","ASDFGHJKL_","ZXCVBNM012"},
    {"1234567890","!@#$%^&*()","-_=+[]{};:"},
    {"\\|,.<>/?~`","\"'!@#$%^&*","()_-+=0123"}
};
static const char*modes[]={"abc","ABC","123","#+="};
static const char*labels[]={"Encrypt file","Decrypt file","Keys"};
static void text(Canvas*c,unsigned x,unsigned y,const char*s){
    canvas_draw_str_aligned(c,x,y,AlignCenter,AlignCenter,s);
}
static void cell(Canvas*c,int x,int y,int w,const char*s,bool selected){
    canvas_set_color(c,ColorBlack);
    if(selected){canvas_draw_box(c,x,y,w,10);canvas_set_color(c,ColorWhite);}
    text(c,x+w/2,y+5,s);canvas_set_color(c,ColorBlack);
}
static void draw(Canvas*c,void*ctx){
    App*a=ctx;furi_mutex_acquire(a->screen_mutex,FuriWaitForever);
    Screen m=a->screen;
    canvas_clear(c);canvas_set_color(c,ColorBlack);
    canvas_set_font(c,FontPrimary);
    if(m.page==PageMenu||m.page==PageKeys){
        text(c,64,7,m.page==PageKeys?"Keys":"null");
        canvas_set_font(c,FontSecondary);
        canvas_draw_line(c,0,13,127,13);
        if(m.page==PageKeys){
            cell(c,3,19,122,"Export keys",m.selection==0);
            cell(c,3,33,122,"Key fingerprint",m.selection==1);
        }else if(!m.has_key){
            if(m.has_recovery){
                text(c,64,25,"Confirm your recovery key");
                cell(c,8,35,112,"Enter passphrase",true);
            }else{
                cell(c,3,19,122,"Create passphrase",m.selection==0);
                cell(c,3,33,122,"Import recovery key",m.selection==1);
            }
        }else{
            for(unsigned i=0;i<3;i++)cell(c,3,16+(int)i*12,122,labels[i],i==m.selection);
        }
        text(c,64,60,m.page==PageKeys?"Back":"Back: exit");
    }else if(m.page==PagePassword){
        text(c,64,6,m.title?m.title:"Your passphrase");canvas_set_font(c,FontSecondary);
        char stars[17];unsigned shown=m.length>16?16:m.length;
        memset(stars,'*',shown);stars[shown]=0;
        char count[20];snprintf(count,sizeof count,"%u/64",m.length);
        canvas_draw_str(c,3,19,shown?stars:"12-64 characters");
        canvas_draw_str_aligned(c,125,16,AlignRight,AlignCenter,count);
        for(unsigned r=0;r<3;r++)for(unsigned j=0;j<10;j++){
            char ch[2]={chars[m.mode][r][j],0};cell(c,4+(int)j*12,22+(int)r*10,12,ch,m.row==r&&m.col==j);
        }
        const char*ctl[]={modes[m.mode],"Space","Del","Done"};
        for(unsigned j=0;j<4;j++)cell(c,2+(int)j*31,53,30,ctl[j],m.row==3&&m.col==j);
    }else{
        text(c,64,9,m.title?m.title:"null");canvas_set_font(c,FontSecondary);
        if(m.line)text(c,64,24,m.line);
        if(m.detail)text(c,64,36,m.detail);
        if(m.progress<=100){
            canvas_draw_frame(c,14,44,100,6);
            if(m.progress)canvas_draw_box(c,15,45,(m.progress*98)/100,4);
        }
        if(m.hint)text(c,64,59,m.hint);
    }
    furi_mutex_release(a->screen_mutex);
}
static void input(InputEvent*event,void*ctx){
    App*a=ctx;
    if(event->type!=InputTypeShort&&!(event->type==InputTypeRepeat&&
        (event->key==InputKeyUp||event->key==InputKeyDown||event->key==InputKeyLeft||event->key==InputKeyRight)))return;
    int key=(int)event->key;furi_message_queue_put(a->events,&key,0);
}
static void show(App*a,Screen m){
    furi_mutex_acquire(a->screen_mutex,FuriWaitForever);a->screen=m;
    furi_mutex_release(a->screen_mutex);view_port_update(a->viewport);
}
static void waitscreen(App*a,const char*title,const char*line,const char*detail,const char*hint,unsigned progress){
    show(a,(Screen){.page=PageProgress,.title=title,.line=line,.detail=detail,.hint=hint,.progress=progress});
}
static int next(App*a,uint32_t ticks){
    int k=EVT_NONE;return furi_message_queue_get(a->events,&k,ticks)==FuriStatusOk?k:EVT_NONE;
}
static void drain(App*a){while(next(a,0)!=EVT_NONE){}}
static void expire_locked(App*a){
    if(a->session.unlocked&&(uint32_t)(furi_get_tick()-a->last_use)>=furi_ms_to_ticks(IDLE_MS))
        null_session_lock(&a->session);
}
static bool unlocked(App*a,bool touch){
    furi_mutex_acquire(a->key_mutex,FuriWaitForever);expire_locked(a);
    bool yes=a->session.unlocked;if(yes&&touch)a->last_use=furi_get_tick();
    furi_mutex_release(a->key_mutex);return yes;
}
static void lock(App*a){
    furi_mutex_acquire(a->key_mutex,FuriWaitForever);null_session_lock(&a->session);
    furi_mutex_release(a->key_mutex);
}
static void idle_timer(void*ctx){
    App*a=ctx;
    if(furi_mutex_acquire(a->key_mutex,0)!=FuriStatusOk)return;
    bool before=a->session.unlocked;expire_locked(a);bool after=a->session.unlocked;
    furi_mutex_release(a->key_mutex);
    if(before&&!after){int event=EVT_TIMEOUT;furi_message_queue_put(a->events,&event,0);}
}
static void menu(App*a,unsigned selected){
    show(a,(Screen){.page=PageMenu,.selection=selected,.has_key=a->has_key,.has_recovery=a->has_recovery,.unlocked=unlocked(a,false)});
}
static DialogMessageButton dialog(App*a,const char*title,const char*body,const char*left,const char*center){
    view_port_enabled_set(a->viewport,false);
    DialogMessage*m=dialog_message_alloc();
    dialog_message_set_header(m,title,64,3,AlignCenter,AlignTop);
    dialog_message_set_text(m,body,64,30,AlignCenter,AlignCenter);
    dialog_message_set_buttons(m,left,center,NULL);
    DialogMessageButton r=dialog_message_show(a->dialogs,m);
    dialog_message_free(m);drain(a);view_port_enabled_set(a->viewport,true);return r;
}
static void note(App*a,const char*title,const char*body){dialog(a,title,body,NULL,"OK");}
static bool pick(App*a,const char*ext,char out[VAULT_PATH]){
    FuriString*start=furi_string_alloc_set("/ext");FuriString*result=furi_string_alloc();
    DialogsFileBrowserOptions options;dialog_file_browser_set_basic_options(&options,ext,NULL);
    options.base_path="/ext";options.hide_ext=false;options.skip_assets=false;
    view_port_enabled_set(a->viewport,false);
    bool ok=dialog_file_browser_show(a->dialogs,result,start,&options);
    if(ok){const char*p=furi_string_get_cstr(result);ok=vault_path_ok(p);if(ok)snprintf(out,VAULT_PATH,"%s",p);}
    furi_string_free(result);furi_string_free(start);drain(a);view_port_enabled_set(a->viewport,true);
    return ok;
}
static bool keyboard(App*a,char pw[65],const char*title){
    unsigned row=0,col=0,mode=0,len=0;bool ok=false;
    null_wipe(pw,65);drain(a);
    while(true){
        show(a,(Screen){.page=PagePassword,.row=row,.col=col,.mode=mode,.length=len,.title=title});
        int key=next(a,FuriWaitForever);unsigned width=row==3?4:10;
        if(key==InputKeyBack)break;
        if(key==InputKeyLeft)col=(col+width-1)%width;
        else if(key==InputKeyRight)col=(col+1)%width;
        else if(key==InputKeyDown){
            if(row==3){row=0;col=col*10/4;}
            else if(row==2){row=3;col=col*4/10;}
            else row++;
        }else if(key==InputKeyUp){
            if(row==0){row=3;col=col*4/10;}
            else if(row==3){row=2;col=col*10/4;}
            else row--;
        }else if(key==InputKeyOk){
            if(row<3){if(len<64)pw[len++]=chars[mode][row][col];}
            else if(col==0)mode=(mode+1)%4;
            else if(col==1){if(len<64)pw[len++]=' ';}
            else if(col==2){if(len)pw[--len]=0;}
            else if(len>=12){ok=true;break;}
            else note(a,"Passphrase","At least 12 characters");
            pw[len]=0;
        }
    }
    if(!ok)null_wipe(pw,65);
    return ok;
}
static int unlock_yield(void*ctx){
    App*a=ctx;
    for(int k=next(a,0);k!=EVT_NONE;k=next(a,0))
        if(k==InputKeyBack){a->cancelled=true;return 0;}
    if((++a->yields&7u)==0)
        waitscreen(a,a->creating?"Creating your key":"Opening your key","About 2 minutes",a->creating?"Only once":"Once each session","Back: cancel",(a->yields*1024u*100u)/NULL_PBKDF2_ROUNDS);
    return 1;
}
static bool unlock(App*a,const uint8_t*recovery){
    char pw[65]={0};if(!keyboard(a,pw,"Your passphrase"))return false;
    a->cancelled=false;a->creating=false;a->yields=0;drain(a);
    waitscreen(a,"Opening your key","About 2 minutes","Once each session","Back: cancel",0);
    furi_mutex_acquire(a->key_mutex,FuriWaitForever);
    null_crypto_set_yield_hook(unlock_yield,a);
    bool ok=null_session_unlock(&a->session,&flipper_crypto,recovery,NULL_KEY_FILE,pw,sizeof pw);
    null_crypto_set_yield_hook(NULL,NULL);
    null_wipe(pw,sizeof pw);a->last_use=furi_get_tick();furi_mutex_release(a->key_mutex);
    if(!ok&&!a->cancelled)note(a,"Unlock failed","Wrong passphrase\nor damaged recovery file");
    return ok;
}
static void import(App*a){
    char path[VAULT_PATH];uint8_t candidate[NULL_KEY_FILE]={0};
    bool existing=a->has_recovery;
    if(existing)memcpy(candidate,a->recovery,sizeof candidate);
    else {
        if(!pick(a,".key",path))return;
        if(!vault_read_key(a->storage,path,candidate)){note(a,"Wrong file","Choose a .key from Null");return;}
        if(dialog(a,"Recovery key","Keep a copy on your computer","Back","Next")!=DialogMessageButtonCenter)goto end;
    }
    if(!unlock(a,candidate))goto end;
    waitscreen(a,"Setting up","Saving your key",NULL,NULL,101);
    if(!existing){
        if(!vault_save_key(a->storage,candidate)){lock(a);note(a,"Could not save key","Check SD card and key file");goto end;}
        memcpy(a->recovery,candidate,NULL_KEY_FILE);a->has_recovery=true;
    }
    if(!vault_pin_key(a->storage,candidate)){lock(a);note(a,"Key not verified","Check your original .key");goto end;}
    a->has_key=true;
    note(a,"Ready","You can encrypt or restore\nfiles now");
end:null_wipe(candidate,sizeof candidate);
}
static bool valid_new_password(const char*pw){
    for(const char*p=pw;*p;p++){
        char x=*p;if(!((x>='a'&&x<='z')||(x>='A'&&x<='Z')||(x>='0'&&x<='9')||x==' '||x=='_'))return false;
    }
    return true;
}
static void create_key(App*a){
    FileInfo info;
    if(storage_common_stat(a->storage,VAULT_KEY,&info)==FSE_OK||
       storage_common_stat(a->storage,VAULT_PUBLIC,&info)==FSE_OK){
        note(a,"Existing key","Restore your existing .key");return;
    }
    if(storage_common_stat(a->storage,VAULT_EXPORT "/null.key",&info)==FSE_OK||
       storage_common_stat(a->storage,VAULT_EXPORT "/null.pub",&info)==FSE_OK){
        note(a,"Existing export","Back up and move the old\nnull-export files first");return;
    }
    char pw[65]={0},confirm[65]={0};uint8_t candidate[NULL_KEY_FILE]={0};
    if(!keyboard(a,pw,"Create passphrase"))goto end;
    if(!valid_new_password(pw)){note(a,"Use letters, numbers","Spaces and _ are allowed");goto end;}
    if(!keyboard(a,confirm,"Repeat passphrase"))goto end;
    if(strcmp(pw,confirm)){note(a,"Passphrases differ","Try again");goto end;}
    null_wipe(confirm,sizeof confirm);
    a->cancelled=false;a->creating=true;a->yields=0;drain(a);
    waitscreen(a,"Creating your key","About 2 minutes","Only once","Back: cancel",0);
    furi_mutex_acquire(a->key_mutex,FuriWaitForever);
    null_crypto_set_yield_hook(unlock_yield,a);
    bool ok=null_session_create(&a->session,&flipper_crypto,pw,sizeof pw,candidate);
    null_crypto_set_yield_hook(NULL,NULL);
    a->last_use=furi_get_tick();furi_mutex_release(a->key_mutex);a->creating=false;
    if(!ok){if(!a->cancelled)note(a,"Could not create key","Try again");goto end;}
    waitscreen(a,"Saving keys","Please wait",NULL,NULL,101);
    if(!vault_export_keys(a->storage,candidate)){
        lock(a);note(a,"Could not export","Check SD card\nKeep any saved export");goto end;
    }
    if(!vault_save_key(a->storage,candidate)){
        lock(a);note(a,"Could not save key","Import your exported .key");goto end;
    }
    memcpy(a->recovery,candidate,NULL_KEY_FILE);a->has_recovery=true;
    if(!vault_pin_key(a->storage,candidate)){
        lock(a);note(a,"Could not verify key","Confirm your recovery key");goto end;
    }
    a->has_key=true;
    note(a,"Keys created","Copy null-export to\nyour computer for backup");
end:
    null_wipe(pw,sizeof pw);null_wipe(confirm,sizeof confirm);null_wipe(candidate,sizeof candidate);
}
static void export_keys(App*a){
    if(!vault_key_ready(a->storage,a->recovery)){
        note(a,"Key changed","Reopen Null to verify key");return;
    }
    if(vault_export_keys(a->storage,a->recovery))
        note(a,"Keys exported","SD card / null-export\nnull.key and null.pub");
    else note(a,"Could not export","Check SD card or move\nold null-export files");
}
static void fingerprint(App*a){
    uint8_t hash[32];char fingerprint[68];const char*hex="0123456789abcdef";
    if(!flipper_crypto.sha256(a->recovery+37,32,hash)){note(a,"Keys","Could not read fingerprint");return;}
    unsigned j=0;
    for(unsigned i=0;i<32;i++){
        if(i&&i%8==0)fingerprint[j++]='\n';
        fingerprint[j++]=hex[hash[i]>>4];fingerprint[j++]=hex[hash[i]&15];
    }
    fingerprint[j]=0;null_wipe(hash,sizeof hash);
    note(a,"Key fingerprint",fingerprint);
}
static void keys(App*a){
    unsigned selected=0;drain(a);
    while(true){
        show(a,(Screen){.page=PageKeys,.selection=selected});
        int key=next(a,FuriWaitForever);
        if(key==InputKeyBack)return;
        if(key==EVT_TIMEOUT||key==EVT_NONE)continue;
        unlocked(a,true);
        if(key==InputKeyUp||key==InputKeyDown)selected^=1u;
        else if(key==InputKeyOk){if(selected==0)export_keys(a);else fingerprint(a);}
    }
}
static const char*error_text(VaultResult r){
    switch(r){
    case VaultLimit:return "File too large\nLimit: 16 MiB";
    case VaultMemory:return "Not enough free RAM";
    case VaultCrypto:return "Could not verify file\nSource kept";
    case VaultExists:return "File already exists\nNothing overwritten";
    case VaultWrite:return "SD write failed\nSource kept";
    case VaultWrongKey:return "File uses a different key";
    case VaultKeyChanged:return "Recovery key changed\nOriginal kept";
    case VaultCancelled:return "Cancelled\nSource kept";
    default:return "Unsupported file";
    }
}
static bool file_progress(void*ctx,const char*phase,uint32_t done,uint32_t total){
    App*a=ctx;
    for(int k=next(a,0);k!=EVT_NONE;k=next(a,0))if(k==InputKeyBack)return false;
    uint32_t now=furi_get_tick();
    if(!done||done==total||now-a->last_progress>=furi_ms_to_ticks(120)){
        unsigned percent=total?(unsigned)((uint64_t)done*100/total):100;
        waitscreen(a,phase,NULL,"Please wait","Back: cancel",percent);a->last_progress=now;
    }
    return true;
}
static void file_action(App*a,bool decrypt){
    char path[VAULT_PATH],output[VAULT_PATH];
    if(!vault_key_ready(a->storage,a->recovery)){lock(a);note(a,"Key changed","Reopen Null to verify key");return;}
    if(!pick(a,decrypt?".null":"*",path))return;
    if(decrypt?!vault_cipher_path(path):!vault_encryptable(path)){note(a,"Cannot use file","Choose a supported file");return;}
    if(decrypt){
        VaultResult check=vault_check_cipher(a->storage,&flipper_crypto,a->recovery+37,path);
        if(check!=VaultOk){note(a,"Cannot decrypt",error_text(check));return;}
        if(!unlocked(a,true)&&!unlock(a,a->recovery))return;
    }
    if(!decrypt){
        char confirm[80];snprintf(confirm,sizeof confirm,"%.20s\nOriginal removed after\nverification",vault_basename(path));
        if(dialog(a,"Encrypt this file?",confirm,"Back","Encrypt")!=DialogMessageButtonCenter)return;
    }
    drain(a);a->last_progress=0;
    waitscreen(a,decrypt?"Restoring":"Encrypting",NULL,"Please wait","Back: cancel",0);
    VaultResult r;
    if(decrypt){
        furi_mutex_acquire(a->key_mutex,FuriWaitForever);expire_locked(a);
        if(!a->session.unlocked){furi_mutex_release(a->key_mutex);note(a,"Key encrypted","Select file again");return;}
        r=vault_decrypt(a->storage,&flipper_crypto,&a->session,path,output,file_progress,a);
        a->last_use=furi_get_tick();furi_mutex_release(a->key_mutex);
    }else{
        r=vault_encrypt(a->storage,&flipper_crypto,a->recovery,path,output,file_progress,a);
        unlocked(a,true);
    }
    if(r==VaultOk){
        if(decrypt)note(a,"Null","File restored");
        else note(a,"Null","File encrypted");
    }else if(r==VaultOriginalKept)note(a,decrypt?"File restored":"File encrypted",decrypt?"Could not remove .null":"Could not remove original");
    else if(r==VaultCancelled)note(a,"Cancelled","Source kept");
    else note(a,decrypt?"Could not restore":"Could not encrypt",error_text(r));
}
int32_t null_app(void*arg){
    (void)arg;App*a=calloc(1,sizeof *a);if(!a)return 1;
    a->gui=furi_record_open(RECORD_GUI);a->dialogs=furi_record_open(RECORD_DIALOGS);
    a->storage=furi_record_open(RECORD_STORAGE);
    a->screen_mutex=furi_mutex_alloc(FuriMutexTypeNormal);a->key_mutex=furi_mutex_alloc(FuriMutexTypeNormal);
    a->events=furi_message_queue_alloc(16,sizeof(int));a->viewport=view_port_alloc();
    a->has_recovery=vault_read_key(a->storage,VAULT_KEY,a->recovery);
    a->has_key=a->has_recovery&&vault_key_ready(a->storage,a->recovery);
    a->screen=(Screen){.page=PageMenu,.has_key=a->has_key,.has_recovery=a->has_recovery};
    view_port_draw_callback_set(a->viewport,draw,a);view_port_input_callback_set(a->viewport,input,a);
    gui_add_view_port(a->gui,a->viewport,GuiLayerFullscreen);
    a->timer=furi_timer_alloc(idle_timer,FuriTimerTypePeriodic,a);
    if(furi_timer_start(a->timer,furi_ms_to_ticks(1000))!=FuriStatusOk){
        note(a,"Null","Could not start idle lock");goto cleanup;
    }
    unsigned selected=0;
    while(true){
        menu(a,selected);int key=next(a,furi_ms_to_ticks(1000));
        if(key==InputKeyBack)break;
        if(key==EVT_NONE||key==EVT_TIMEOUT)continue;
        unlocked(a,true);
        if(!a->has_key){
            if(a->has_recovery){if(key==InputKeyOk)import(a);}
            else if(key==InputKeyUp||key==InputKeyDown)selected=selected==0?1:0;
            else if(key==InputKeyOk){if(selected==0)create_key(a);else import(a);}
            if(a->has_key)selected=0;
            continue;
        }
        if(key==InputKeyUp)selected=(selected+2)%3;
        else if(key==InputKeyDown)selected=(selected+1)%3;
        else if(key==InputKeyOk){if(selected==2)keys(a);else file_action(a,selected==1);}
    }
    {
        lock(a);
        if(a->has_key){waitscreen(a,"Key encrypted","Key wiped from RAM","Encrypted files unchanged","Restored files readable",101);furi_delay_ms(2000);}
    }
cleanup:
    lock(a);null_crypto_set_yield_hook(NULL,NULL);
    furi_timer_stop(a->timer);furi_timer_free(a->timer);
    view_port_enabled_set(a->viewport,false);gui_remove_view_port(a->gui,a->viewport);view_port_free(a->viewport);
    furi_message_queue_free(a->events);furi_mutex_free(a->screen_mutex);furi_mutex_free(a->key_mutex);
    furi_record_close(RECORD_STORAGE);furi_record_close(RECORD_DIALOGS);furi_record_close(RECORD_GUI);
    null_wipe(a,sizeof *a);free(a);return 0;
}
