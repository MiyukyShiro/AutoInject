/* SPDX-License-Identifier: GPL-3.0-or-later
   AutoInject - Copyright (C) 2026 the AutoInject authors. See LICENSE. */

/* autoinject - per-game payload loader for the PS5.
 *
 * Creates one folder per installed game in /data/autoinject/ (named after
 * the game) and, whenever a game starts, sends every *.elf / *.bin in that
 * game's folder to the ELF loader on 127.0.0.1:9021, in alphabetical order.
 *
 *   /data/autoinject/<Game name>/.titleid     title id, e.g. PPSA38500 (written by autoinject)
 *   /data/autoinject/<Game name>/delay.txt    seconds to wait after the game starts (default 20)
 *   /data/autoinject/<Game name>/NN_name.elf  payloads, loaded in name order
 *   NN_name@PORT.elf   only sent if nothing listens on PORT yet; afterwards
 *                      autoinject waits (max 30 s) until PORT is open.
 */

#include <pthread.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <fnmatch.h>
#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>

#define ROOT          "/data/autoinject"
#define KNOWN_FILE    ROOT "/.known"
#define LOG_FILE      ROOT "/autoinject.log"
#define ELFLDR_PORT   9021
#define LOCK_PORT     9031
#define DEFAULT_DELAY 20
#define MAX_TITLES    512
#define MAX_PAYLOADS  32
#define VERSION       "3.4"

/* page/notification language: ROOT/language.txt holds "de" or "en" */
#define LANG_FILE     ROOT "/language.txt"
static int g_en;
#define TR(de, en)    (g_en ? (en) : (de))
#define WEB_PORT      8095
#define TILE_ID       "AINJ00001"
#define TILE_DIR      "/user/app/" TILE_ID

/* icon0.png for the home screen tile, embedded at build time */
__asm__(
  ".section .rodata\n"
  ".balign 16\n"
  ".global icon_start\n"
  "icon_start:\n"
  ".incbin \"icon0.png\"\n"
  ".global icon_end\n"
  "icon_end:\n"
  ".previous\n"
);
extern const char icon_start[];
extern const char icon_end[];

#include <dlfcn.h>
#include <ps5/kernel.h>

/* Firmware as 0xMMmm (BCD), e.g. 0x1360 for 13.60; 0 = unknown */
static unsigned
fw_code(void) {
  static unsigned fw;
  if(!fw) fw = (kernel_get_fw_version() >> 16) & 0xffff;
  return fw;
}

static const char*
fw_text(void) {
  static char s[8];
  unsigned v = fw_code();
  if(!s[0]) snprintf(s, sizeof(s), "%x.%02x", v >> 8, v & 0xff);
  return s;
}

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct app_info {
  uint32_t app_id;
  uint64_t unknown1;
  uint32_t app_type;
  char     title_id[10];
  char     unknown2[0x3c];
} app_info_t;

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

typedef struct notify_request {
  int  type;
  int  req_id;
  int  priority;
  int  msg_id;
  int  target_id;
  int  user_id;
  int  unk1;
  int  unk2;
  int  app_id;
  int  error_num;
  int  unk3;
  char use_icon_image_uri;
  char message[1024];
  char icon_uri[1024];
  char unk[1024];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

/* title id -> folder, rebuilt on every scan */
typedef struct {
  char title_id[16];
  char folder[512];
  pid_t injected_pid;   /* game pid we already handled */
} title_t;

static void ensure_settings(const char *folder);
static void menu_extras_check(const title_t *t);
static void lang_switch(FILE *f, const char *back);
static void load_lang(void);
static void html_esc(FILE *f, const char *s);

static title_t g_titles[MAX_TITLES];
static int g_ntitles = 0;


static void
logf_(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  FILE *f = fopen(LOG_FILE, "a");
  if(f) {
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d %s\n", tm.tm_year + 1900,
            tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, buf);
    fclose(f);
  }
  printf("[autoinject] %s\n", buf);
}


static void
notify(const char *fmt, ...) {
  notify_request_t req;
  va_list ap;

  memset(&req, 0, sizeof(req));
  va_start(ap, fmt);
  vsnprintf(req.message, sizeof(req.message), fmt, ap);
  va_end(ap);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}


/* ---------- small file helpers ---------- */

static char*
read_file(const char *path, size_t *len_out) {
  int fd = open(path, O_RDONLY);
  struct stat st;
  char *buf;

  if(fd < 0) return NULL;
  if(fstat(fd, &st) || st.st_size <= 0 || st.st_size > 64*1024*1024) {
    close(fd);
    return NULL;
  }
  if(!(buf = malloc(st.st_size + 1))) {
    close(fd);
    return NULL;
  }
  size_t off = 0;
  while(off < (size_t)st.st_size) {
    ssize_t n = read(fd, buf + off, st.st_size - off);
    if(n <= 0) break;
    off += n;
  }
  close(fd);
  buf[off] = 0;
  if(len_out) *len_out = off;
  return buf;
}


static int
write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if(!f) return -1;
  fputs(text, f);
  fclose(f);
  return 0;
}


static void
trim(char *s) {
  size_t n = strlen(s);
  while(n && (s[n-1] == '\n' || s[n-1] == '\r' || s[n-1] == ' ' || s[n-1] == '\t')) {
    s[--n] = 0;
  }
  size_t i = 0;
  while(s[i] == ' ' || s[i] == '\t') i++;
  if(i) memmove(s, s + i, n - i + 1);
}


/* ---------- game names ---------- */

/* First "titleName": "..." in a PS5 param.json. */
static int
name_from_param_json(const char *title_id, char *out, size_t outlen) {
  char path[256];
  char *buf, *p, *q;

  snprintf(path, sizeof(path), "/user/appmeta/%s/param.json", title_id);
  if(!(buf = read_file(path, NULL))) return -1;

  if(!(p = strstr(buf, "\"titleName\""))) goto fail;
  if(!(p = strchr(p + 11, ':'))) goto fail;
  if(!(p = strchr(p, '"'))) goto fail;
  p++;
  if(!(q = strchr(p, '"'))) goto fail;
  if((size_t)(q - p) >= outlen) q = p + outlen - 1;
  memcpy(out, p, q - p);
  out[q - p] = 0;
  free(buf);
  return out[0] ? 0 : -1;

fail:
  free(buf);
  return -1;
}


/* applicationCategoryType from param.json; 0 = game. -1 if unknown. */
static int
category_from_param_json(const char *title_id) {
  char path[256];
  char *buf, *p;
  int cat = -1;

  snprintf(path, sizeof(path), "/user/appmeta/%s/param.json", title_id);
  if(!(buf = read_file(path, NULL))) return -1;
  if((p = strstr(buf, "\"applicationCategoryType\""))) {
    if((p = strchr(p + 25, ':'))) cat = atoi(p + 1);
  }
  free(buf);
  return cat;
}


/* TITLE from a PS4 param.sfo. */
static int
name_from_param_sfo(const char *title_id, char *out, size_t outlen) {
  char path[256];
  size_t len;
  uint8_t *buf;

  snprintf(path, sizeof(path), "/system_data/priv/appmeta/%s/param.sfo", title_id);
  if(!(buf = (uint8_t*)read_file(path, &len))) return -1;
  if(len < 20 || memcmp(buf, "\0PSF", 4)) goto fail;

  uint32_t key_tab  = *(uint32_t*)(buf + 8);
  uint32_t data_tab = *(uint32_t*)(buf + 12);
  uint32_t count    = *(uint32_t*)(buf + 16);

  for(uint32_t i = 0; i < count; i++) {
    uint8_t *e = buf + 20 + i * 16;
    if(e + 16 > buf + len) break;
    uint16_t key_off  = *(uint16_t*)(e + 0);
    uint32_t data_len = *(uint32_t*)(e + 4);
    uint32_t data_off = *(uint32_t*)(e + 12);
    if(key_tab + key_off >= len) break;
    if(strcmp((char*)buf + key_tab + key_off, "TITLE")) continue;
    if(data_tab + data_off + data_len > len) break;
    size_t n = strnlen((char*)buf + data_tab + data_off, data_len);
    if(n >= outlen) n = outlen - 1;
    memcpy(out, buf + data_tab + data_off, n);
    out[n] = 0;
    free(buf);
    return out[0] ? 0 : -1;
  }

fail:
  free(buf);
  return -1;
}


/* Make a name safe for a folder: no / \ : * ? " < > | and control chars. */
static void
sanitize(char *s) {
  for(char *p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if(c < 0x20 || strchr("/\\:*?\"<>|", c)) *p = ' ';
  }
  trim(s);
  /* collapse double spaces */
  char *r = s, *w = s;
  while(*r) {
    if(*r == ' ' && w > s && w[-1] == ' ') { r++; continue; }
    *w++ = *r++;
  }
  *w = 0;
}


static int
is_title_id(const char *s) {
  if(strlen(s) != 9) return 0;
  for(int i = 0; i < 4; i++) if(s[i] < 'A' || s[i] > 'Z') return 0;
  for(int i = 4; i < 9; i++) if(s[i] < '0' || s[i] > '9') return 0;
  return 1;
}


/* Only real games get a folder: PS5 games (category 0) and PS4 games,
   no media apps and no homebrew (PPSA9xxxx and non-PPSA/CUSA ids). */
static int
is_game(const char *title_id) {
  if(!is_title_id(title_id)) return 0;
  if(!strncmp(title_id, "CUSA", 4)) return 1;
  if(strncmp(title_id, "PPSA", 4)) return 0;
  if(title_id[4] == '9') return 0;
  return category_from_param_json(title_id) == 0;
}


/* ---------- the known list (titles we already made a folder for) ---------- */

static int
is_known(const char *title_id) {
  char *buf = read_file(KNOWN_FILE, NULL);
  int found = 0;
  if(!buf) return 0;
  for(char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
    trim(line);
    if(!strcmp(line, title_id)) { found = 1; break; }
  }
  free(buf);
  return found;
}


static void
add_known(const char *title_id) {
  FILE *f = fopen(KNOWN_FILE, "a");
  if(f) {
    fprintf(f, "%s\n", title_id);
    fclose(f);
  }
}


/* ---------- folder scan ---------- */

static title_t*
find_title(const char *title_id) {
  for(int i = 0; i < g_ntitles; i++) {
    if(!strcmp(g_titles[i].title_id, title_id)) return &g_titles[i];
  }
  return NULL;
}


/* Rebuild the title id -> folder map from ROOT/<folder>/.titleid,
   keeping the injected_pid of titles we already had. */
static void
scan_folders(void) {
  static title_t old[MAX_TITLES];
  int nold = g_ntitles;
  DIR *d;
  struct dirent *de;

  memcpy(old, g_titles, sizeof(title_t) * nold);
  g_ntitles = 0;

  if(!(d = opendir(ROOT))) return;
  while((de = readdir(d)) && g_ntitles < MAX_TITLES) {
    char path[600];
    char *tid;

    if(de->d_name[0] == '.') continue;
    snprintf(path, sizeof(path), ROOT "/%s/.titleid", de->d_name);
    if(!(tid = read_file(path, NULL))) continue;
    trim(tid);
    if(is_title_id(tid)) {
      title_t *t = &g_titles[g_ntitles++];
      memset(t, 0, sizeof(*t));
      snprintf(t->title_id, sizeof(t->title_id), "%s", tid);
      snprintf(t->folder, sizeof(t->folder), ROOT "/%s", de->d_name);
      ensure_settings(t->folder);
      for(int i = 0; i < nold; i++) {
        if(!strcmp(old[i].title_id, tid)) t->injected_pid = old[i].injected_pid;
      }
    }
    free(tid);
  }
  closedir(d);
}


/* Make a folder for every installed game that never had one. A folder the
   user deleted is not made again (the title stays in .known). */
static void
create_game_folders(void) {
  DIR *d;
  struct dirent *de;
  int created = 0;

  if(!(d = opendir("/user/appmeta"))) return;
  while((de = readdir(d))) {
    const char *tid = de->d_name;
    char name[256];
    char folder[600];
    char path[700];
    struct stat st;

    if(!is_title_id(tid)) continue;
    if(find_title(tid) || is_known(tid)) continue;
    if(!is_game(tid)) continue;

    if(name_from_param_json(tid, name, sizeof(name)) &&
       name_from_param_sfo(tid, name, sizeof(name))) {
      snprintf(name, sizeof(name), "%s", tid);
    }
    sanitize(name);
    if(!name[0]) snprintf(name, sizeof(name), "%s", tid);

    snprintf(folder, sizeof(folder), ROOT "/%s", name);
    if(stat(folder, &st) == 0) {
      /* name taken (two games with the same name): add the id */
      snprintf(folder, sizeof(folder), ROOT "/%s (%s)", name, tid);
    }
    if(mkdir(folder, 0777) && errno != EEXIST) {
      logf_("mkdir %s failed: %s", folder, strerror(errno));
      continue;
    }
    snprintf(path, sizeof(path), "%s/.titleid", folder);
    write_file(path, tid);
    add_known(tid);
    logf_("new folder: %s (%s)", folder, tid);
    created++;
  }
  closedir(d);

  if(created) scan_folders();
}


/* ---------- sending payloads ---------- */

static int
port_open(int port) {
  struct sockaddr_in sa;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int ok;

  if(fd < 0) return 0;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ok = connect(fd, (struct sockaddr*)&sa, sizeof(sa)) == 0;
  close(fd);
  return ok;
}


static int send_to_elfldr_once(const char *path);

/* elfldr can be briefly gone (ps5upload swaps it on start): retry */
static int
send_to_elfldr(const char *path) {
  for(int attempt = 1; attempt <= 6; attempt++) {
    if(!send_to_elfldr_once(path)) return 0;
    logf_("  retry %d for %s in 3 s", attempt, strrchr(path, '/') + 1);
    sleep(3);
  }
  return -1;
}


static int
send_to_elfldr_once(const char *path) {
  struct sockaddr_in sa;
  size_t len, off = 0;
  char *buf;
  int fd;

  if(!(buf = read_file(path, &len))) {
    logf_("cannot read %s", path);
    return -1;
  }
  if((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    free(buf);
    return -1;
  }
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(ELFLDR_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(connect(fd, (struct sockaddr*)&sa, sizeof(sa))) {
    logf_("elfldr not reachable on %d: %s", ELFLDR_PORT, strerror(errno));
    close(fd);
    free(buf);
    return -1;
  }
  while(off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if(n <= 0) break;
    off += n;
  }
  close(fd);
  free(buf);
  return off == len ? 0 : -1;
}


/* "02_ps5debug@744.elf" -> 744, else 0 */
static int
wait_port_of(const char *name) {
  const char *at = strrchr(name, '@');
  if(!at) return 0;
  return atoi(at + 1);
}


static int
is_payload(const char *name) {
  size_t n = strlen(name);
  if(name[0] == '.') return 0;
  if(n > 4 && !strcasecmp(name + n - 4, ".elf")) return 1;
  if(n > 4 && !strcasecmp(name + n - 4, ".bin")) return 1;
  return 0;
}


static int
cmp_str(const void *a, const void *b) {
  return strcasecmp(*(char* const*)a, *(char* const*)b);
}


/* kinfo_proc of one pid. The PS5 kernel's struct is not the SDK's size,
   so use a big buffer and only require the fields we read. */
static int
get_kinfo(pid_t pid, struct kinfo_proc *out) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
  static char buf[8192];
  size_t len = sizeof(buf);

  memset(buf, 0, sizeof(buf));
  if(sysctl(mib, 4, buf, &len, NULL, 0)) return -1;
  if(len < offsetof(struct kinfo_proc, ki_comm) + sizeof(out->ki_comm)) return -1;
  memcpy(out, buf, len < sizeof(*out) ? len : sizeof(*out));
  return out->ki_pid == pid ? 0 : -1;
}


static int
game_alive(pid_t pid) {
  struct kinfo_proc ki;
  memset(&ki, 0, sizeof(ki));
  if(get_kinfo(pid, &ki) == 0)
    return !strcmp(ki.ki_comm, "eboot.bin");
  /* sysctl unusable: fall back to "does the pid exist" */
  return kill(pid, 0) == 0 || errno == EPERM;
}


/* ---------- per game settings (einstellungen.txt) ---------- */

typedef struct {
  int wait_loaded;  /* 1: wait until the game finished loading */
  int seconds;      /* fixed wait when wait_loaded == 0 */
  int extra;        /* seconds after that */
  int max_wait;     /* give up waiting for "loaded" after this */
  int calm;         /* memory must stay stable this long */
} settings_t;

#define SETTINGS_FILE "einstellungen.txt"

static const char default_settings[] =
  "# AutoInject - Einstellungen fuer dieses Spiel\n"
  "#\n"
  "# warten=geladen   warten, bis das Spiel fertig geladen hat\n"
  "#                  (der Speicherverbrauch bleibt eine Weile gleich)\n"
  "# warten=sekunden  feste Wartezeit ab Spielstart (siehe sekunden=)\n"
  "warten=geladen\n"
  "\n"
  "# feste Wartezeit, nur bei warten=sekunden\n"
  "sekunden=20\n"
  "\n"
  "# zusaetzliche Sekunden, nachdem das Spiel geladen ist\n"
  "extra=10\n"
  "\n"
  "# so lange muss der Speicher ruhig bleiben, damit das Spiel als geladen gilt\n"
  "ruhezeit=20\n"
  "\n"
  "# spaetestens nach so vielen Sekunden wird trotzdem geladen\n"
  "maxwarten=240\n"
  "\n"
  "# Pro Mod im Dateinamen:\n"
  "#   name@744.elf   nur laden, wenn Port 744 noch zu ist, dann warten bis er offen ist\n"
  "#   name+30s.elf   vor diesem Payload noch 30 Sekunden warten\n";


static int
clampi(int v, int lo, int hi) {
  return v < lo ? lo : v > hi ? hi : v;
}


static void
load_settings(const char *folder, settings_t *s) {
  char path[700];
  char *txt;

  s->wait_loaded = 1;
  s->seconds  = DEFAULT_DELAY;
  s->extra    = 10;
  s->max_wait = 240;
  s->calm     = 20;

  snprintf(path, sizeof(path), "%s/" SETTINGS_FILE, folder);
  if(!(txt = read_file(path, NULL))) return;

  for(char *line = strtok(txt, "\n"); line; line = strtok(NULL, "\n")) {
    char *eq;
    trim(line);
    if(line[0] == '#' || !(eq = strchr(line, '='))) continue;
    *eq = 0;
    char *key = line, *val = eq + 1;
    trim(key);
    trim(val);
    if(!strcasecmp(key, "warten"))
      s->wait_loaded = strncasecmp(val, "sek", 3) != 0;
    else if(!strcasecmp(key, "sekunden"))  s->seconds  = clampi(atoi(val), 0, 900);
    else if(!strcasecmp(key, "extra"))     s->extra    = clampi(atoi(val), 0, 900);
    else if(!strcasecmp(key, "maxwarten")) s->max_wait = clampi(atoi(val), 10, 1800);
    else if(!strcasecmp(key, "ruhezeit"))  s->calm     = clampi(atoi(val), 5, 300);
  }
  free(txt);
}


static void
ensure_settings(const char *folder) {
  char path[700];
  struct stat st;
  snprintf(path, sizeof(path), "%s/" SETTINGS_FILE, folder);
  if(stat(path, &st)) write_file(path, default_settings);
}


/* "02_leonida+30s.elf" -> 30, else 0 */
static int
pre_delay_of(const char *name) {
  const char *p = strrchr(name, '+');
  if(!p) return 0;
  int v = atoi(p + 1);
  return clampi(v, 0, 900);
}


/* sleeps, returns 1 if the game closed meanwhile */
static int
sleep_alive(pid_t pid, int seconds) {
  for(int s = 0; s < seconds; s++) {
    if(!game_alive(pid)) return 1;
    sleep(1);
  }
  return !game_alive(pid);
}


/* virtual size + resident memory of a process, in bytes; 0 if gone */
static uint64_t
proc_mem(pid_t pid) {
  struct kinfo_proc ki;
  memset(&ki, 0, sizeof(ki));
  if(get_kinfo(pid, &ki)) return 0;
  return (uint64_t)ki.ki_size + (uint64_t)ki.ki_rssize * PAGE_SIZE;
}


/* Wait until the game's memory stops growing for cfg->calm seconds
   (at least 30 s after start), or cfg->max_wait passed.
   Returns 1 if the game closed meanwhile. */
static int
wait_until_loaded(pid_t pid, const settings_t *cfg, const char *game) {
  uint64_t ref = proc_mem(pid);
  int stable = 0;

  for(int s = 1; s <= cfg->max_wait; s++) {
    sleep(1);
    if(!game_alive(pid)) {
      logf_("%s closed before injecting", game);
      return 1;
    }
    uint64_t now = proc_mem(pid);
    uint64_t diff = now > ref ? now - ref : ref - now;

    if(diff <= ref / 100) {   /* within 1 % */
      stable++;
    } else {
      stable = 0;
      ref = now;
    }
    if(s % 10 == 0) {
      logf_("  %3d s: %llu MiB, stable %d s", s,
            (unsigned long long)(now >> 20), stable);
    }
    if(stable >= cfg->calm && s >= 30) {
      logf_("%s loaded after %d s (%llu MiB)", game, s,
            (unsigned long long)(now >> 20));
      return 0;
    }
  }
  logf_("%s: not stable after %d s, injecting anyway", game, cfg->max_wait);
  return 0;
}


/* "02_LeonidaLoader_v0.4b1+30s@744.elf" -> "leonidaloader":
   no order prefix, tags, version, extension; lower case letters/digits only */
static void
base_name(const char *file, char *out, size_t n) {
  char tmp[256];
  const char *p = file;

  while(*p >= '0' && *p <= '9') p++;          /* "02" */
  if(p != file && (*p == '_' || *p == '-' || *p == ' ')) p++;
  else p = file;
  snprintf(tmp, sizeof(tmp), "%s", p);

  char *cut;
  if((cut = strrchr(tmp, '.'))) *cut = 0;      /* .elf */
  if((cut = strchr(tmp, '@'))) *cut = 0;       /* @744 */
  if((cut = strchr(tmp, '+'))) *cut = 0;       /* +30s */
  /* version: "_v1.2", "-v1.2", " v1.2", "_1.2" */
  for(char *q = tmp + 1; *q; q++) {
    if((q[0] == '_' || q[0] == '-' || q[0] == ' ') &&
       (((q[1] == 'v' || q[1] == 'V') && q[2] >= '0' && q[2] <= '9') ||
        (q[1] >= '0' && q[1] <= '9'))) {
      *q = 0;
      break;
    }
  }
  size_t o = 0;
  for(char *q = tmp; *q && o + 1 < n; q++) {
    char c = *q;
    if(c >= 'A' && c <= 'Z') c += 32;
    if((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[o++] = c;
  }
  out[o] = 0;
}


/* Newest file with the same base name: the one in the game folder or one in
   Payload Manager (/data/pldmgr/payloads/{local,repo}/<slot>/). Newest =
   latest modification time. path is replaced if a newer one is found. */
static void
newest_version(char *path, size_t plen, char *shown, size_t slen) {
  static const char *srcs[] = {"local", "repo"};
  char want[256], have[256], dir[600], sub[900], cand[1200];
  struct stat st;
  time_t best = 0;

  const char *file = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
  base_name(file, want, sizeof(want));
  snprintf(shown, slen, "%s", file);
  if(!want[0]) return;
  if(stat(path, &st) == 0) best = st.st_mtime;

  for(int s = 0; s < 2; s++) {
    DIR *d1, *d2;
    struct dirent *e1, *e2;
    snprintf(dir, sizeof(dir), "/data/pldmgr/payloads/%s", srcs[s]);
    if(!(d1 = opendir(dir))) continue;
    while((e1 = readdir(d1))) {
      if(e1->d_name[0] == '.') continue;
      snprintf(sub, sizeof(sub), "%s/%s", dir, e1->d_name);
      if(!(d2 = opendir(sub))) continue;
      while((e2 = readdir(d2))) {
        if(!is_payload(e2->d_name)) continue;
        base_name(e2->d_name, have, sizeof(have));
        if(strcmp(have, want)) continue;
        snprintf(cand, sizeof(cand), "%s/%s", sub, e2->d_name);
        if(stat(cand, &st) || st.st_mtime <= best) continue;
        best = st.st_mtime;
        snprintf(path, plen, "%s", cand);
        snprintf(shown, slen, "%s (neueste Version aus Payload Manager)", e2->d_name);
      }
      closedir(d2);
    }
    closedir(d1);
  }
}


static void
inject(title_t *t, pid_t pid) {
  char *names[MAX_PAYLOADS];
  int n = 0, sent = 0;
  char path[1200], shown[400];
  DIR *d;
  struct dirent *de;

  if(!(d = opendir(t->folder))) return;
  while((de = readdir(d)) && n < MAX_PAYLOADS) {
    if(is_payload(de->d_name)) names[n++] = strdup(de->d_name);
  }
  closedir(d);
  menu_extras_check(t);   /* the chosen menu's scripts/data are in place */
  if(!n) return;   /* nothing to do for this game (cheats: CheatRunner) */
  qsort(names, n, sizeof(char*), cmp_str);

  settings_t cfg;
  load_settings(t->folder, &cfg);

  const char *game = strrchr(t->folder, '/') + 1;
  if(cfg.wait_loaded) {
    logf_("%s (%s) started, pid %d: %d payload(s), waiting until loaded "
          "(stable %d s, max %d s) + %d s", game, t->title_id, pid, n,
          cfg.calm, cfg.max_wait, cfg.extra);
    notify(TR("AutoInject: %s erkannt\n%d Payload(s) sobald das Spiel geladen ist",
              "AutoInject: %s detected\n%d payload(s) once the game has loaded"),
           game, n);
    if(wait_until_loaded(pid, &cfg, game)) goto out;
  } else {
    logf_("%s (%s) started, pid %d: %d payload(s) in %d s", game,
          t->title_id, pid, n, cfg.seconds);
    notify(TR("AutoInject: %s erkannt\n%d Payload(s) in %d s",
              "AutoInject: %s detected\n%d payload(s) in %d s"), game, n, cfg.seconds);
    if(sleep_alive(pid, cfg.seconds)) {
      logf_("%s closed before injecting", game);
      goto out;
    }
  }
  if(sleep_alive(pid, cfg.extra)) {
    logf_("%s closed before injecting", game);
    goto out;
  }

  for(int i = 0; i < n; i++) {
    int port = wait_port_of(names[i]);
    int pre  = pre_delay_of(names[i]);
    snprintf(path, sizeof(path), "%s/%s", t->folder, names[i]);

    if(pre) {
      logf_("  %s: waiting %d s first (+%ds)", names[i], pre, pre);
      if(sleep_alive(pid, pre)) {
        logf_("%s closed before injecting", game);
        goto out;
      }
    }

    if(port && port_open(port)) {
      logf_("  %s: port %d already open, skipped", names[i], port);
      continue;
    }
    if(!sent) {   /* remember the game process, survives an AutoInject restart */
      char mark[64];
      snprintf(mark, sizeof(mark), "%s %d\n", t->title_id, pid);
      write_file(ROOT "/.injected", mark);
    }
    newest_version(path, sizeof(path), shown, sizeof(shown));
    if(send_to_elfldr(path)) {
      logf_("  %s: FAILED", shown);
      notify(TR("AutoInject: %s fehlgeschlagen", "AutoInject: %s failed"), names[i]);
      continue;
    }
    sent++;
    logf_("  %s: sent (%s)", shown, path);

    if(port) {
      int w;
      for(w = 0; w < 30 && !port_open(port); w++) sleep(1);
      logf_("  %s: port %d %s after %d s", names[i], port,
            port_open(port) ? "open" : "STILL CLOSED", w);
    } else {
      sleep(2);
    }
  }
  notify(TR("AutoInject: %d/%d Payload(s) in %s geladen",
            "AutoInject: %d/%d payload(s) loaded into %s"), sent, n, game);

out:
  for(int i = 0; i < n; i++) free(names[i]);
}


/* ---------- watching for games ---------- */

static void
check_running_games(void) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t size = 0;
  void *buf;

  if(sysctl(mib, 4, NULL, &size, NULL, 0)) return;
  size += size / 4;
  if(!(buf = malloc(size))) return;
  if(sysctl(mib, 4, buf, &size, NULL, 0)) {
    free(buf);
    return;
  }

  for(char *p = buf; p < (char*)buf + size;) {
    struct kinfo_proc *ki = (struct kinfo_proc*)p;
    app_info_t ai;
    title_t *t;

    if(ki->ki_structsize <= 0) break;
    p += ki->ki_structsize;

    if(strcmp(ki->ki_comm, "eboot.bin")) continue;

    char tid[16] = "";
    memset(&ai, 0, sizeof(ai));
    if(!sceKernelGetAppInfo(ki->ki_pid, &ai)) {
      snprintf(tid, sizeof(tid), "%.9s", ai.title_id);
    }
    t = find_title(tid);

    /* fallback: the running game's sandbox, /mnt/sandbox/<TITLEID>_000 */
    if(!t) {
      for(int i = 0; i < g_ntitles && !t; i++) {
        char sb[64];
        struct stat st;
        snprintf(sb, sizeof(sb), "/mnt/sandbox/%s_000", g_titles[i].title_id);
        if(stat(sb, &st) == 0) t = &g_titles[i];
      }
    }

    static pid_t last_logged = 0;
    if(last_logged != ki->ki_pid) {
      last_logged = ki->ki_pid;
      logf_("game process pid %d: app info title '%s' (rc ok=%d) -> %s",
            ki->ki_pid, tid, tid[0] != 0, t ? t->title_id : "no folder");
    }
    if(!t) continue;
    if(t->injected_pid == ki->ki_pid) continue;

    /* handled by an earlier AutoInject run (same game process)? */
    char mark[64], *prev;
    snprintf(mark, sizeof(mark), "%s %d", t->title_id, ki->ki_pid);
    if((prev = read_file(ROOT "/.injected", NULL))) {
      trim(prev);
      int same = !strcmp(prev, mark);
      free(prev);
      if(same) {
        logf_("%s pid %d already handled before restart, skipped",
              t->title_id, ki->ki_pid);
        t->injected_pid = ki->ki_pid;
        continue;
      }
    }

    t->injected_pid = ki->ki_pid;
    inject(t, ki->ki_pid);
  }
  free(buf);
}


static int
single_instance(void) {
  struct sockaddr_in sa;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) return -1;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(LOCK_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(bind(fd, (struct sockaddr*)&sa, sizeof(sa)) || listen(fd, 1)) {
    close(fd);
    return -1;
  }
  return fd;   /* kept open for the life of the process */
}


static void
write_readme(void) {
  write_file(ROOT "/LIESMICH.txt",
    "AutoInject " VERSION "  (English below)\n"
    "\n"
    "Seite: http://<PS5-IP>:8095   BootManager: http://<PS5-IP>:8095/boot\n"
    "\n"
    "Fuer jedes installierte Spiel gibt es hier einen Ordner.\n"
    "Payloads (.elf / .bin), die du in einen Ordner legst, werden geladen,\n"
    "sobald das Spiel startet - in alphabetischer Reihenfolge.\n"
    "  01_name.elf        Reihenfolge ueber Nummern am Anfang\n"
    "  01_name@744.elf    nur laden, wenn Port 744 noch zu ist, dann warten\n"
    "                     bis Port 744 offen ist (z.B. ps5debug)\n"
    "  02_name+30s.elf    vor diesem Payload noch 30 Sekunden warten\n"
    "  einstellungen.txt  wann geladen wird (Standard: sobald das Spiel\n"
    "                     fertig geladen hat, dann 10 s extra)\n"
    "  .titleid           nicht loeschen - so wird der Ordner dem Spiel zugeordnet\n"
    "\n"
    "Mod-Menues: Auf der Seite hat jedes Spiel mit Menue eine Karte.\n"
    "\"Herunterladen und verwenden\" laedt das Menue beim Autor herunter (ueber\n"
    "den Payload Manager), prueft die SHA-256-Pruefsumme und richtet es ein.\n"
    "Schalter AN/AUS pro Spiel. Eigene Menues: menus.tsv + Ordner menus/.\n"
    "Cheats und Patches: CheatRunner.\n"
    "\n"
    "BootManager: boot.txt legt fest, welche Payloads beim Konsolenstart\n"
    "geladen werden (immer die neueste Version, sichere Reihenfolge).\n"
    "Auto-Update: update.txt. Sprache: Knoepfe oben rechts (language.txt).\n"
    "Protokoll: autoinject.log\n"
    "\n"
    "---------------------------------------------------------------------\n"
    "\n"
    "Page: http://<PS5-IP>:8095   BootManager: http://<PS5-IP>:8095/boot\n"
    "\n"
    "There is a folder here for every installed game. Payloads (.elf / .bin)\n"
    "in a folder are loaded when the game starts, in alphabetical order.\n"
    "  01_name.elf        order by the number at the start\n"
    "  01_name@744.elf    only load if port 744 is closed, then wait until it\n"
    "                     is open (e.g. ps5debug)\n"
    "  02_name+30s.elf    wait 30 more seconds before this payload\n"
    "  einstellungen.txt  when to load (default: once the game has finished\n"
    "                     loading, then 10 s more)\n"
    "  .titleid           do not delete - it links the folder to the game\n"
    "\n"
    "Mod menus: every game with a menu has a card on the page. \"Download and\n"
    "use\" downloads the menu from its author (through the Payload Manager),\n"
    "checks its SHA-256 and sets it up. ON/OFF switch per game.\n"
    "Your own menus: menus.tsv + folder menus/. Cheats and patches: CheatRunner.\n"
    "\n"
    "BootManager: boot.txt lists the payloads loaded at console start (always\n"
    "the newest version, in a safe order). Auto-update: update.txt.\n"
    "Language: buttons at the top right (language.txt). Log: autoinject.log\n");
}


/* boot.txt for a new user: every known payload, all switched off */
static void
write_boot_template(void) {
  write_file(ROOT "/boot.txt",
    "# BootManager - payloads loaded at console start / beim Konsolenstart.\n"
    "# One per line. Remove the # to switch one on / # entfernen zum Einschalten.\n"
    "# Only payloads installed in the Payload Manager can be loaded; the newest\n"
    "# version is used and the order is sorted safely (etaHEN first, ps5upload last).\n"
    "# kstuff, elfldr and autoinject are autoloaded by the Payload Manager itself.\n"
    "#etahen\n#shadowmountplus\n#nanodns\n#pkgmgr\n#webfm\n#ftpsrv\n#cheatrunner\n"
    "#garlic\n#ps5debug\n#ps5library\n#titan\n#noupdate\n#ps5upload\n");
}

/* ---------- BootManager ----------
 *
 * Payload Manager only autoloads kstuff, elfldr and autoinject. Everything
 * else is listed in /data/autoinject/boot.txt and loaded here, in a safe
 * order, newest version of each, skipping what already runs, retrying while
 * elfldr is busy and checking that each payload really came up.
 */

#define PLD_ROOT   "/data/pldmgr/payloads"
#define BOOT_FILE  ROOT "/boot.txt"
#define BOOT_DONE  ROOT "/.boot_done"
#define BOOT_MAX   48

typedef struct {
  const char *id;      /* role id used in boot.txt */
  const char *match;   /* lower-case part of the file name */
  const char *proc;    /* process name prefix when running, or NULL */
  int         port;    /* port it opens, or 0 */
  int         rank;    /* load order */
  int         settle;  /* seconds to wait after it started */
} role_t;

static const role_t g_roles[] = {
  {"kstuff",          "kstuff",           "kstuff.elf",          0,    0,  3},
  {"elfldr",          "elfldr",           "elfldr.elf",          9021, 1,  1},
  {"etahen",          "etahen",           "etaHEN",              0,    10, 8},
  {"shadowmountplus", "shadowmount",      "shadowmountplus",     0,    20, 2},
  {"nanodns",         "nanodns",          "nanodns.elf",         0,    30, 1},
  {"pkgmgr",          "pkg-manager",      "pkgmgr.elf",          0,    40, 1},
  {"pkgmgr",          "pkgmgr",           "pkgmgr.elf",          0,    40, 1},
  {"webfm",           "web-file-manager", "web-file-mgr",        0,    41, 1},
  {"ftpsrv",          "ftpsrv",           "ftpsrv",              2121, 42, 1},
  {"cheatrunner",     "cheatrunner",      "CheatRunner",         0,    50, 1},
  {"garlic",          "garlic-savemgr",   NULL,                  0,    51, 1},
  {"ps5debug",        "ps5debug",         NULL,                  744,  52, 2},
  /* after ShadowMountPlus and CheatRunner (which takes 9999): the library
     remembers port 19999 and serves its tile there */
  {"ps5library",      "ps5-library",      NULL,                  19999, 55, 3},
  {"titan",           "titan-core",       NULL,                  0,    60, 2},
  {"noupdate",        "noupdate",         NULL,                  0,    61, 1},
  {"ps5upload",       "ps5upload",        "ps5upload.elf",       0,    90, 3},
};
#define NROLES (int)(sizeof(g_roles) / sizeof(g_roles[0]))

typedef struct {
  char id[64];
  char path[512];
  char file[128];
  int  rank;
  int  order;          /* position in boot.txt, keeps the user's order for ties */
  const role_t *role;
  char status[96];
} boot_item_t;

static boot_item_t g_boot[BOOT_MAX];
static int g_nboot = 0;
static int g_boot_running = 0;
static void  render_updates(FILE *f);    /* update.c */
static void* update_thread(void *arg);   /* update.c: arg NULL = after boot, else button */
static char g_boot_summary[160] = "";   /* "" = not run yet */
static void  render_boot_setup(FILE *f);              /* download.c */
static void  boot_setup_set(const char *role, int on); /* download.c */
static void  boot_starter_start(void);                 /* download.c */


static void
str_lower(char *dst, const char *src, size_t n) {
  size_t i;
  for(i = 0; i + 1 < n && src[i]; i++) {
    dst[i] = (src[i] >= 'A' && src[i] <= 'Z') ? src[i] + 32 : src[i];
  }
  dst[i] = 0;
}


static const role_t*
role_of_file(const char *name) {
  char low[256];
  str_lower(low, name, sizeof(low));
  for(int i = 0; i < NROLES; i++) {
    if(strstr(low, g_roles[i].match)) return &g_roles[i];
  }
  return NULL;
}


/* Newest file (by modification time) for an id: a role id or a slot like
   "local/titan-core". Returns 0 and fills path/file when found. */
static int
resolve_payload(const char *id, char *path, size_t plen, char *file, size_t flen,
                const role_t **role_out) {
  const char *srcs[] = {"local", "repo"};
  time_t best = 0;
  int found = 0;

  *role_out = NULL;
  for(int i = 0; i < NROLES; i++) {
    if(!strcmp(g_roles[i].id, id)) { *role_out = &g_roles[i]; break; }
  }

  for(int s = 0; s < 2; s++) {
    char dir[256];
    DIR *d;
    struct dirent *de;

    snprintf(dir, sizeof(dir), PLD_ROOT "/%s", srcs[s]);
    if(!(d = opendir(dir))) continue;
    while((de = readdir(d))) {
      char slot[300], sub[600];
      DIR *d2;
      struct dirent *f;

      if(de->d_name[0] == '.') continue;
      snprintf(slot, sizeof(slot), "%s/%s", srcs[s], de->d_name);
      snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
      if(!(d2 = opendir(sub))) continue;
      while((f = readdir(d2))) {
        char full[900];
        struct stat st;
        int hit;

        if(!is_payload(f->d_name)) continue;
        const role_t *fr = role_of_file(f->d_name);
        if(*role_out) hit = fr && !strcmp(fr->id, id);
        else          hit = !strcmp(slot, id);
        if(!hit) continue;

        snprintf(full, sizeof(full), "%s/%s", sub, f->d_name);
        if(stat(full, &st)) continue;
        if(!found || st.st_mtime > best) {
          best = st.st_mtime;
          snprintf(path, plen, "%s", full);
          snprintf(file, flen, "%s", f->d_name);
          found = 1;
        }
      }
      closedir(d2);
    }
    closedir(d);
  }
  return found ? 0 : -1;
}


static int
proc_running(const char *prefix) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t size = 0;
  void *buf;
  int found = 0;

  if(!prefix) return 0;
  if(sysctl(mib, 4, NULL, &size, NULL, 0)) return 0;
  size += size / 4;
  if(!(buf = malloc(size))) return 0;
  if(!sysctl(mib, 4, buf, &size, NULL, 0)) {
    for(char *p = buf; p < (char*)buf + size;) {
      struct kinfo_proc *ki = (struct kinfo_proc*)p;
      if(ki->ki_structsize <= 0) break;
      p += ki->ki_structsize;
      if(!strncmp(ki->ki_comm, prefix, strlen(prefix))) { found = 1; break; }
    }
  }
  free(buf);
  return found;
}


static int
cmp_boot(const void *a, const void *b) {
  const boot_item_t *x = a, *y = b;
  if(x->rank != y->rank) return x->rank - y->rank;
  return x->order - y->order;
}


/* Reads boot.txt into g_boot, resolved and sorted. */
static void
boot_plan(void) {
  char *txt = read_file(BOOT_FILE, NULL);
  int order = 0;

  g_nboot = 0;
  if(!txt) {   /* new user: a list to choose from, nothing switched on */
    write_boot_template();
    return;
  }
  for(char *line = strtok(txt, "\n"); line && g_nboot < BOOT_MAX;
      line = strtok(NULL, "\n")) {
    trim(line);
    if(!line[0] || line[0] == '#') continue;

    boot_item_t *b = &g_boot[g_nboot];
    memset(b, 0, sizeof(*b));
    snprintf(b->id, sizeof(b->id), "%s", line);
    b->order = order++;
    if(resolve_payload(b->id, b->path, sizeof(b->path), b->file, sizeof(b->file),
                       &b->role)) {
      snprintf(b->status, sizeof(b->status), TR("nicht gefunden", "not found"));
      b->rank = 100;
    } else {
      if(!b->role) b->role = role_of_file(b->file);
      b->rank = b->role ? b->role->rank : 55;
      snprintf(b->status, sizeof(b->status), TR("wartet", "waiting"));
    }
    g_nboot++;
  }
  free(txt);
  qsort(g_boot, g_nboot, sizeof(boot_item_t), cmp_boot);
}


/* ---------- talking to Payload Manager (127.0.0.1:8084) ---------- */

#define PM_PORT 8084

static int wait_elfldr(int seconds);

/* Sends one HTTP request to Payload Manager, returns the status code
   (0 if it does not answer). The body goes to resp. */
static int
pm_request(const char *method, const char *path, char *resp, size_t rlen) {
  struct sockaddr_in sa;
  struct timeval tv = {10, 0};
  char req[1024];
  size_t got = 0;
  int fd, code = 0;

  if(resp && rlen) resp[0] = 0;
  if((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) return 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(PM_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(connect(fd, (struct sockaddr*)&sa, sizeof(sa))) {
    close(fd);
    return 0;
  }
  int n = snprintf(req, sizeof(req),
                   "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-PLDMGR-Request: 1\r\n"
                   "Content-Length: 0\r\nConnection: close\r\n\r\n", method, path);
  write(fd, req, n);

  static char buf[16384];
  for(;;) {
    ssize_t r = read(fd, buf + got, sizeof(buf) - 1 - got);
    if(r <= 0) break;
    got += r;
    if(got >= sizeof(buf) - 1) break;
  }
  buf[got] = 0;
  close(fd);

  if(!strncmp(buf, "HTTP/", 5)) {
    char *sp = strchr(buf, ' ');
    if(sp) code = atoi(sp + 1);
  }
  if(resp && rlen) {
    char *body = strstr(buf, "\r\n\r\n");
    snprintf(resp, rlen, "%s", body ? body + 4 : "");
  }
  return code;
}


/* "/data/pldmgr/payloads/local/titan-core/X.elf" -> "local/titan-core" */
static int
pm_slot_of(const char *path, char *slot, size_t n) {
  const char *p = path + strlen(PLD_ROOT "/");
  const char *slash;
  if(strncmp(path, PLD_ROOT "/", strlen(PLD_ROOT "/"))) return -1;
  if(!(slash = strchr(p, '/')) || !(slash = strchr(slash + 1, '/'))) return -1;
  size_t len = slash - p;
  if(len >= n) return -1;
  /* percent-encode spaces */
  size_t o = 0;
  for(size_t i = 0; i < len && o + 4 < n; i++) {
    if(p[i] == ' ') { memcpy(slot + o, "%20", 3); o += 3; }
    else slot[o++] = p[i];
  }
  slot[o] = 0;
  return 0;
}


/* Launch through Payload Manager first (its own loader does not depend on
   elfldr), fall back to elfldr. Returns 0 on success; *via says how. */
static int
launch_payload(const char *path, const char **via) {
  char slot[300], url[400];

  if(!pm_slot_of(path, slot, sizeof(slot))) {
    snprintf(url, sizeof(url), "/loadpayload:%s", slot);
    for(int attempt = 0; attempt < 3; attempt++) {
      int code = pm_request("POST", url, NULL, 0);
      if(code >= 200 && code < 300) {
        *via = "Payload Manager";
        return 0;
      }
      logf_("  Payload Manager answered %d for %s", code, slot);
      if(code == 0) sleep(2);
      else break;
    }
  }
  *via = "elfldr";
  if(!wait_elfldr(60)) {
    logf_("  elfldr not reachable either");
    return -1;
  }
  return send_to_elfldr(path);
}


/* Short summary of Payload Manager's own autoload, for the boot page. */
static void
pm_status(char *out, size_t n) {
  static char body[4096];
  char ver[32] = "";
  int code = pm_request("GET", "/version", ver, sizeof(ver));
  if(code != 200) {
    snprintf(out, n, "%s", TR("Payload Manager antwortet nicht", "Payload Manager does not answer"));
    return;
  }
  trim(ver);
  pm_request("GET", "/autoload_status", body, sizeof(body));

  int succ = 0, fail = 0, skip = 0;
  char *p;
  if((p = strstr(body, "\"successful\":"))) succ = atoi(p + 13);
  if((p = strstr(body, "\"failed\":")))     fail = atoi(p + 9);
  if((p = strstr(body, "\"skipped\":")))    skip = atoi(p + 10);
  snprintf(out, n, TR("Payload Manager %s verbunden &middot; eigener Autoload: "
              "%d OK, %d Fehler, %d &uuml;bersprungen",
              "Payload Manager %s connected &middot; its own autoload: "
              "%d OK, %d errors, %d skipped"), ver, succ, fail, skip);
}


static int
wait_elfldr(int seconds) {
  for(int i = 0; i < seconds; i++) {
    if(port_open(ELFLDR_PORT)) return 1;
    sleep(1);
  }
  return port_open(ELFLDR_PORT);
}


#define BOOT_SENT ROOT "/.boot_sent"

static void
boot_stamp(char *out, size_t n) {
  struct timeval bt;
  size_t len = sizeof(bt);
  if(sysctlbyname("kern.boottime", &bt, &len, NULL, 0)) bt.tv_sec = 0;
  snprintf(out, n, "%ld", (long)bt.tv_sec);
}


/* ids already sent since this console start (payloads we cannot see run) */
static int
sent_this_boot(const char *id) {
  char stamp[32], *txt;
  int found = 0;

  boot_stamp(stamp, sizeof(stamp));
  if(!(txt = read_file(BOOT_SENT, NULL))) return 0;
  char *line = strtok(txt, "\n");
  if(line && !strcmp(line, stamp)) {
    while((line = strtok(NULL, "\n"))) {
      if(!strcmp(line, id)) { found = 1; break; }
    }
  }
  free(txt);
  return found;
}


static void
mark_sent(const char *id) {
  char stamp[32], *txt;
  int same = 0;

  boot_stamp(stamp, sizeof(stamp));
  if((txt = read_file(BOOT_SENT, NULL))) {
    char *nl = strchr(txt, '\n');
    if(nl) *nl = 0;
    same = !strcmp(txt, stamp);
    free(txt);
  }
  FILE *f = fopen(BOOT_SENT, same ? "a" : "w");
  if(!f) return;
  if(!same) fprintf(f, "%s\n", stamp);
  fprintf(f, "%s\n", id);
  fclose(f);
}


static void*
boot_thread(void *arg) {
  int ok = 0, skipped = 0, failed = 0;
  char failed_names[128] = "";

  (void)arg;
  g_boot_running = 1;
  boot_plan();
  logf_("BootManager: %d payload(s) in boot.txt", g_nboot);

  for(int i = 0; i < g_nboot; i++) {
    boot_item_t *b = &g_boot[i];
    const role_t *r = b->role;

    if(!b->path[0]) { failed++; continue; }

    if(r && ((r->proc && proc_running(r->proc)) || (r->port && port_open(r->port)))) {
      snprintf(b->status, sizeof(b->status), TR("lief schon", "already running"));
      logf_("BootManager: %s already running", b->file);
      skipped++;
      continue;
    }
    if((!r || (!r->proc && !r->port)) && sent_this_boot(b->id)) {
      snprintf(b->status, sizeof(b->status), TR("schon geladen (seit Konsolenstart)", "already loaded (since console start)"));
      skipped++;
      continue;
    }
    snprintf(b->status, sizeof(b->status), TR("wird geladen...", "loading..."));
    const char *via = "";
    if(launch_payload(b->path, &via)) {
      snprintf(b->status, sizeof(b->status), TR("FEHLER beim Senden", "ERROR while sending"));
      failed++;
      if(strlen(failed_names) < 100) {
        strcat(failed_names, failed_names[0] ? ", " : "");
        strcat(failed_names, b->id);
      }
      continue;
    }

    /* verify */
    int up = 1, waited = 0;
    if(r && (r->proc || r->port)) {
      up = 0;
      for(waited = 0; waited < 20; waited++) {
        if((r->proc && proc_running(r->proc)) || (r->port && port_open(r->port))) {
          up = 1;
          break;
        }
        sleep(1);
      }
    }
    if(up) {
      if(r && (r->proc || r->port))
        snprintf(b->status, sizeof(b->status), TR("OK, laeuft nach %d s (%s)", "OK, running after %d s (%s)"), waited, via);
      else
        snprintf(b->status, sizeof(b->status), TR("OK, gestartet (%s)", "OK, started (%s)"), via);
      logf_("BootManager: %s OK via %s", b->file, via);
      mark_sent(b->id);
      ok++;
      sleep(r ? r->settle : 2);
    } else {
      snprintf(b->status, sizeof(b->status), TR("FEHLER: startet nicht", "ERROR: does not start"));
      logf_("BootManager: %s sent but not running", b->file);
      failed++;
      if(strlen(failed_names) < 100) {
        strcat(failed_names, failed_names[0] ? ", " : "");
        strcat(failed_names, b->id);
      }
    }
  }

  snprintf(g_boot_summary, sizeof(g_boot_summary),
           TR("%d geladen, %d liefen schon, %d Fehler", "%d loaded, %d already running, %d errors"), ok, skipped, failed);
  logf_("BootManager: %s", g_boot_summary);
  if(failed) notify(TR("BootManager: %d Fehler\n%s", "BootManager: %d errors\n%s"), failed, failed_names);
  else       notify(TR("BootManager: alles OK\n%d geladen, %d liefen schon", "BootManager: all OK\n%d loaded, %d already running"), ok, skipped);
  g_boot_running = 0;

  /* then look for newer payload versions (update.txt: auto=an) */
  update_thread(NULL);
  return NULL;
}


/* Run once per console start. */
static void
boot_start(void) {
  struct timeval bt;
  size_t len = sizeof(bt);
  char stamp[32], *old;
  pthread_t th;

  if(sysctlbyname("kern.boottime", &bt, &len, NULL, 0)) bt.tv_sec = 0;
  snprintf(stamp, sizeof(stamp), "%ld", (long)bt.tv_sec);
  if((old = read_file(BOOT_DONE, NULL))) {
    trim(old);
    int same = !strcmp(old, stamp);
    free(old);
    if(same) {
      boot_plan();
      for(int i = 0; i < g_nboot; i++) {
        snprintf(g_boot[i].status, sizeof(g_boot[i].status), TR("beim Start erledigt", "done at console start"));
      }
      snprintf(g_boot_summary, sizeof(g_boot_summary),
               TR("beim Konsolenstart schon gelaufen (Protokoll unten)", "already ran at console start (log below)"));
      return;
    }
  }
  write_file(BOOT_DONE, stamp);
  pthread_create(&th, NULL, boot_thread, NULL);
}


/* status/summary texts are stored in the language of the moment they were
   written; show them in the current one */
static void
html_tr(FILE *f, const char *s) {
  static const char *pairs[][2] = {
    {"beim Konsolenstart schon gelaufen (Protokoll unten)", "already ran at console start (log below)"},
    {"schon geladen (seit Konsolenstart)", "already loaded (since console start)"},
    {"aktualisiert, aktiv nach dem n\xC3\xA4" "chsten Start", "updated, active after the next start"},
    {"FEHLER: neue Version nicht im Payload Manager", "ERROR: new version not in the Payload Manager"},
    {"Ausnahme (update.txt), nicht installiert", "exception (update.txt), not installed"},
    {"verf\xC3\xBC" "gbar (Auto-Update aus)", "available (auto-update off)"},
    {"Auto-Update aus (update.txt)", "auto-update off (update.txt)"},
    {"Payload Manager antwortet nicht", "Payload Manager does not answer"},
    {"beim Start erledigt", "done at console start"},
    {"FEHLER: startet nicht", "ERROR: does not start"},
    {"FEHLER beim Senden", "ERROR while sending"},
    {"wird installiert...", "installing..."},
    {"wird geladen...", "loading..."},
    {"nicht gefunden", "not found"},
    {"alles aktuell", "all up to date"},
    {"lief schon", "already running"},
    {"pr\xC3\xBC" "fe...", "checking..."},
    {"wartet", "waiting"},
  };
  for(size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    if(!strcmp(s, pairs[i][!g_en])) { html_esc(f, pairs[i][g_en]); return; }
  }
  html_esc(f, s);
}


static void
render_boot_page(FILE *f) {
  fputs("<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>BootManager</title><style>"
        "body{font-family:sans-serif;background:#0f1f1a;color:#e6fff4;margin:0;padding:32px 48px}"
        "h1{margin:0 0 4px;font-size:40px}h1 span{color:#4be3a2}"
        ".sub{color:#8fc7b0;margin-bottom:24px;font-size:20px}"
        "table{border-collapse:collapse;width:100%;font-size:19px}"
        "td,th{padding:10px 14px;text-align:left;border-bottom:1px solid #22443a}"
        "th{color:#8fc7b0}.ok{color:#4be3a2}.err{color:#ff6b6b}.mono{font-family:monospace;font-size:16px}"
        "a.btn{display:inline-block;background:#1f8a5e;color:#fff;text-decoration:none;padding:12px 22px;border-radius:10px;margin:0 10px 24px 0;font-size:18px}"
        "pre{background:#07120e;padding:16px;border-radius:12px;font-size:14px;white-space:pre-wrap;max-height:380px;overflow:auto}"
        "a.btn.small{padding:8px 16px;font-size:16px;margin:0 0 0 8px}a.btn.grey{background:#2a4a3e}"
        ".dim{color:#6f9585}.hint{background:#173a2e;border-left:4px solid #4be3a2;padding:12px 16px;border-radius:8px;font-size:18px}"
        "</style></head><body>", f);
  char pm[256];
  pm_status(pm, sizeof(pm));
  int a, b2, c2;
  fprintf(f, "<h1>&#9881; Boot<span>Manager</span></h1><div class='sub'>%s",
          g_boot_running ? TR("l&auml;uft gerade &middot; ", "running now &middot; ") : "");
  if(!g_boot_summary[0])
    fputs(TR("noch nicht gelaufen", "not run yet"), f);
  else if(sscanf(g_boot_summary, "%d %*s %d %*s %*s %d", &a, &b2, &c2) == 3 ||
          sscanf(g_boot_summary, "%d %*s %d %*s %*s %*s %d", &a, &b2, &c2) == 3)
    fprintf(f, TR("%d geladen, %d liefen schon, %d Fehler", "%d loaded, %d already running, %d errors"),
            a, b2, c2);
  else
    html_tr(f, g_boot_summary);
  fprintf(f, "</div><div class='sub'>%s</div>", pm);
  lang_switch(f, "/boot");
  fprintf(f, "<a class='btn' href='/boot/run'>%s</a>"
             "<a class='btn' href='/boot'>%s</a>"
             "<a class='btn' href='/'>AutoInject</a>",
          TR("Jetzt fehlende laden", "Load missing now"), TR("Aktualisieren", "Refresh"));
  fprintf(f, "<table><tr><th>#</th><th>Payload</th><th>%s</th><th>Status</th></tr>",
          TR("Datei (neueste Version)", "File (newest version)"));
  for(int i = 0; i < g_nboot; i++) {
    boot_item_t *b = &g_boot[i];
    const char *cls = !strncmp(b->status, "OK", 2) || !strncmp(b->status, "lief", 4) ||
                      !strncmp(b->status, "beim", 4) || !strncmp(b->status, "already", 7) ||
                      !strncmp(b->status, "done", 4) ? "ok" :
                      !strncmp(b->status, "FEHLER", 6) || !strncmp(b->status, "nicht", 5) ||
                      !strncmp(b->status, "ERROR", 5) || !strncmp(b->status, "not ", 4) ? "err" : "";
    fprintf(f, "<tr><td>%d</td><td>", i + 1);
    html_esc(f, b->id);
    fputs("</td><td class='mono'>", f);
    html_esc(f, b->file[0] ? b->file : "-");
    fprintf(f, "</td><td class='%s'>", cls);
    html_tr(f, b->status);
    fputs("</td></tr>", f);
  }
  fputs(TR("</table><p class='sub'>Reihenfolge und Auswahl: " BOOT_FILE
           " &middot; kstuff, elfldr und AutoInject l&auml;dt der Payload Manager</p>",
           "</table><p class='sub'>Order and selection: " BOOT_FILE
           " &middot; kstuff, elfldr and AutoInject are loaded by the Payload Manager</p>"), f);
  render_boot_setup(f);
  render_updates(f);
  fprintf(f, "<h2>%s</h2><pre>", TR("Protokoll", "Log"));
  size_t len;
  char *log = read_file(LOG_FILE, &len);
  if(log) {
    html_esc(f, len > 5000 ? log + len - 5000 : log);
    free(log);
  }
  fputs("</pre></body></html>", f);
}


/* ---------- home screen tile ---------- */

/* Writes /user/app/AINJ00001/sce_sys/{param.json,icon0.png} and registers
   it. The tile is a link to this daemon's web page, like Payload Manager's. */
__attribute__((unused)) static void
install_tile(void) {
  static const char param[] =
    "{\n"
    "    \"titleId\": \"" TILE_ID "\",\n"
    "    \"applicationCategoryType\": 65536,\n"
    "    \"deeplinkUri\": \"http://127.0.0.1:8095/\",\n"
    "    \"localizedParameters\": {\n"
    "        \"defaultLanguage\": \"en-US\",\n"
    "        \"en-US\": {\n"
    "            \"titleName\": \"AutoInject\"\n"
    "        }\n"
    "    }\n"
    "}";
  char path[256];
  struct stat st;
  int fd, err;

  snprintf(path, sizeof(path), "%s/sce_sys/icon0.png", TILE_DIR);
  if(stat(path, &st) == 0 && st.st_size == icon_end - icon_start &&
     stat("/user/appmeta/" TILE_ID, &st) == 0) {
    return;   /* already installed */
  }

  mkdir(TILE_DIR, 0777);
  mkdir(TILE_DIR "/sce_sys", 0777);
  write_file(TILE_DIR "/sce_sys/param.json", param);
  if((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0777)) >= 0) {
    write(fd, icon_start, icon_end - icon_start);
    close(fd);
  }

  void *lib = dlopen("libSceAppInstUtil.sprx", RTLD_LAZY);
  if(!lib) {
    logf_("dlopen libSceAppInstUtil: %s", dlerror());
    return;
  }
  int (*init)(void) = dlsym(lib, "sceAppInstUtilInitialize");
  int (*install)(const char*, const char*, void*) =
    dlsym(lib, "sceAppInstUtilAppInstallTitleDir");
  if(!init || !install) {
    logf_("sceAppInstUtil symbols missing");
    return;
  }
  logf_("installing home screen tile...");
  if((err = init())) {
    logf_("sceAppInstUtilInitialize: 0x%x", err);
    return;
  }
  if((err = install(TILE_ID, "/user/app/", 0))) {
    logf_("tile install failed: 0x%x", err);
    return;
  }
  logf_("home screen tile installed (" TILE_ID ")");
}


/* ---------- mod menu choice per game (menus.tsv from the PC script) ---------- */

#define MENU_DIR  ROOT "/menus"
#define MENU_LIST ROOT "/menus.tsv"
#define MAX_MENUS 32

typedef struct {
  char id[48], title_id[16], name[96], version[32], file[160];
  char images[400], controls[200], needs[200], desc[600];
  char extras[600];   /* "stored>dir;stored>dir": files in MENU_DIR and where they go */
  char desc_en[600], controls_en[200];   /* English texts ("" = use the German ones) */
  int builtin;        /* 1 + index in BUILTIN_MENUS, 0 = from menus.tsv */
} menu_t;

typedef struct { const char *src, *name, *sha, *dir; } builtin_extra_t;
typedef struct {
  const char *id, *tid, *name, *version, *desc, *desc_en, *controls, *controls_en, *needs;
  const char *images, *url, *inner, *file, *sha, *license, *repo;
  const char *get;    /* url "" = not shipped: the user gets the file here and copies it to menus/ */
  const char *pkg;    /* zip pattern in menus/ (e.g. the Ko-fi download), unpacked by AutoInject */
  const char *pkg_files;   /* "entry pattern>menus|/data/dir/;..." */
  const char *pld;    /* payload it needs: "<Payload Manager id>><boot.txt name>" */
  builtin_extra_t extras[4];
} builtin_menu_t;
#include "builtin_menus.h"

static void menu_download_start(const menu_t *m);
static void menu_pkg_unpack(void);          /* download.c */
static void menu_needs_start(const char *id);   /* download.c */
static volatile int g_dl_running;
static char g_dl_menu[48], g_dl_status[240], g_dl_status_id[48];

static menu_t g_menus[MAX_MENUS];
static int g_nmenus;


/* id \t title_id \t name \t version \t file \t images(,) \t controls \t needs \t description
   [\t extras \t description (en) \t controls (en)] */
static int
load_menus_into(menu_t *arr, int max) {
  menu_pkg_unpack();
  char *txt = read_file(MENU_LIST, NULL), *save = NULL;
  int nm = 0;
  /* no menus.tsv (a new user): only the built-in menus below */
  for(char *line = txt ? strtok_r(txt, "\n", &save) : NULL; line && nm < max;
      line = strtok_r(NULL, "\n", &save)) {
    char *col[12] = {0};
    int k = 0;
    trim(line);
    if(!line[0] || line[0] == '#') continue;
    col[k++] = line;
    for(char *p = line; *p && k < 12; p++) {
      if(*p == '\t') { *p = 0; col[k++] = p + 1; }
    }
    if(k < 9) continue;
    menu_t *m = &arr[nm++];
    m->builtin = 0;
    snprintf(m->extras, sizeof(m->extras), "%s", k >= 10 && strcmp(col[9], "-") ? col[9] : "");
    snprintf(m->desc_en, sizeof(m->desc_en), "%s", k >= 11 && strcmp(col[10], "-") ? col[10] : "");
    snprintf(m->controls_en, sizeof(m->controls_en), "%s", k >= 12 && strcmp(col[11], "-") ? col[11] : "");
    snprintf(m->id, sizeof(m->id), "%s", col[0]);
    snprintf(m->title_id, sizeof(m->title_id), "%s", col[1]);
    snprintf(m->name, sizeof(m->name), "%s", col[2]);
    snprintf(m->version, sizeof(m->version), "%s", col[3]);
    snprintf(m->file, sizeof(m->file), "%s", col[4]);
    snprintf(m->images, sizeof(m->images), "%s", col[5]);
    snprintf(m->controls, sizeof(m->controls), "%s", col[6]);
    snprintf(m->needs, sizeof(m->needs), "%s", col[7]);
    snprintf(m->desc, sizeof(m->desc), "%s", col[8]);
  }
  free(txt);
  /* the built-in public menus, unless menus.tsv has the same id */
  for(size_t b = 0; b < N_BUILTIN_MENUS && nm < max; b++) {
    const builtin_menu_t *bm = &BUILTIN_MENUS[b];
    int have = 0;
    for(int i = 0; i < nm; i++) have |= !strcmp(arr[i].id, bm->id);
    if(have) continue;
    menu_t *m = &arr[nm++];
    memset(m, 0, sizeof(*m));
    m->builtin = (int)b + 1;
    snprintf(m->id, sizeof(m->id), "%s", bm->id);
    snprintf(m->title_id, sizeof(m->title_id), "%s", bm->tid);
    snprintf(m->name, sizeof(m->name), "%s", bm->name);
    snprintf(m->version, sizeof(m->version), "%s", bm->version);
    snprintf(m->file, sizeof(m->file), "%s", bm->file);
    if(!bm->url[0]) {   /* bring your own: newest file in menus/ matching the pattern */
      char best[160] = "", pat[160];
      time_t bt = 0;
      DIR *d;
      struct dirent *de;
      struct stat st;
      snprintf(pat, sizeof(pat), "%s", bm->file);
      if((d = opendir(MENU_DIR))) {
        while((de = readdir(d))) {
          char fp[400];
          if(fnmatch(pat, de->d_name, FNM_CASEFOLD)) continue;
          snprintf(fp, sizeof(fp), MENU_DIR "/%s", de->d_name);
          if(stat(fp, &st) || (best[0] && st.st_mtime <= bt)) continue;
          bt = st.st_mtime;
          snprintf(best, sizeof(best), "%s", de->d_name);
        }
        closedir(d);
      }
      if(best[0]) {
        snprintf(m->file, sizeof(m->file), "%s", best);
      } else {   /* none yet: a name with the same base, so an active copy is still recognized */
        size_t k = 0;
        for(const char *c = bm->file; *c && k + 1 < sizeof(m->file); c++)
          if(*c != '*' && *c != '?') m->file[k++] = *c;
        m->file[k] = 0;
      }
    }
    snprintf(m->images, sizeof(m->images), "%s", bm->images);
    snprintf(m->controls, sizeof(m->controls), "%s", bm->controls);
    snprintf(m->controls_en, sizeof(m->controls_en), "%s", bm->controls_en);
    snprintf(m->needs, sizeof(m->needs), "%s", bm->needs[0] ? bm->needs : "-");
    snprintf(m->desc, sizeof(m->desc), "%s", bm->desc);
    snprintf(m->desc_en, sizeof(m->desc_en), "%s", bm->desc_en);
    for(int x = 0; x < 4 && bm->extras[x].src; x++) {
      size_t l = strlen(m->extras);
      snprintf(m->extras + l, sizeof(m->extras) - l, "%s%s__%s>%s", l ? ";" : "",
               bm->id, bm->extras[x].name, bm->extras[x].dir);
    }
  }
  return nm;
}


static void
load_menus(void) {
  g_nmenus = load_menus_into(g_menus, MAX_MENUS);
}


/* safe names for URLs and files: letters, digits, - _ . only */
static int
safe_name(const char *s) {
  if(!s[0] || s[0] == '.' || strstr(s, "..")) return 0;
  for(; *s; s++) {
    if(!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
         (*s >= '0' && *s <= '9') || *s == '-' || *s == '_' || *s == '.')) return 0;
  }
  return 1;
}


/* file in the game folder that belongs to menu m (same base name), or NULL */
static int
menu_file_in(const char *folder, const menu_t *m, char *out, size_t n) {
  char want[256], have[256];
  DIR *d;
  struct dirent *de;
  int found = 0;

  base_name(m->file, want, sizeof(want));
  if(!(d = opendir(folder))) return 0;
  while((de = readdir(d))) {
    if(!is_payload(de->d_name)) continue;
    base_name(de->d_name, have, sizeof(have));
    if(!strcmp(have, want)) {
      if(out) snprintf(out, n, "%s", de->d_name);
      found = 1;
      break;
    }
  }
  closedir(d);
  return found;
}


static int
copy_file(const char *src, const char *dst) {
  size_t len = 0;
  char *buf = read_file(src, &len);
  if(!buf) return -1;
  FILE *f = fopen(dst, "wb");
  if(!f) { free(buf); return -1; }
  size_t w = fwrite(buf, 1, len, f);
  fclose(f);
  free(buf);
  if(w != len) { unlink(dst); return -1; }
  return 0;
}


/* ---------- extra files of a menu (scripts, translations, data) ----------
   menus.tsv column 10: "stored>dir;stored>dir". `stored` is a file in
   MENU_DIR, named "<menu id>__<file name>"; it is copied to dir/<file name>.
   Only targets under /data/ are allowed. */

/* where extra `stored` of menu m goes; -1 if the entry is not acceptable */
static int
extra_target(const menu_t *m, const char *stored, const char *dir, char *out, size_t n) {
  char pre[64];
  if(!safe_name(stored) || strncmp(dir, "/data/", 6) || strstr(dir, "..")) return -1;
  for(const char *p = dir; *p; p++) {
    if(!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
         *p == '/' || *p == '-' || *p == '_' || *p == '.')) return -1;
  }
  snprintf(pre, sizeof(pre), "%s__", m->id);
  const char *name = strncmp(stored, pre, strlen(pre)) ? stored : stored + strlen(pre);
  size_t dl = strlen(dir);
  snprintf(out, n, "%s%s%s", dir, dir[dl - 1] == '/' ? "" : "/", name);
  return 0;
}


static void
mkdirs(const char *dir) {
  char tmp[512];
  snprintf(tmp, sizeof(tmp), "%s", dir);
  for(char *p = tmp + 1; *p; p++) {
    if(*p != '/') continue;
    *p = 0;
    mkdir(tmp, 0777);
    *p = '/';
  }
  mkdir(tmp, 0777);
}


static int
same_content(const char *a, const char *b) {
  size_t la = 0, lb = 0;
  char *x = read_file(a, &la), *y = read_file(b, &lb);
  int same = x && y && la == lb && !memcmp(x, y, la);
  free(x);
  free(y);
  return same;
}


/* Copies the extra files of menu m to their folders. only_missing: just put
   back files that are not there (game start). A different existing file is
   kept as <name>.bak before it is replaced. Returns the number of failures;
   *copied gets how many were copied. */
static int
install_extras(const menu_t *m, int only_missing, int *copied) {
  char list[600], *save = NULL;
  int fail = 0;

  *copied = 0;
  snprintf(list, sizeof(list), "%s", m->extras);
  for(char *e = strtok_r(list, ";", &save); e; e = strtok_r(NULL, ";", &save)) {
    char *gt = strchr(e, '>'), src[400], dst[600], dir[512];
    struct stat st;
    if(!gt) continue;
    *gt = 0;
    trim(e);
    trim(gt + 1);
    snprintf(dir, sizeof(dir), "%s", gt + 1);
    if(extra_target(m, e, dir, dst, sizeof(dst))) {
      logf_("menu %s: extra '%s' -> '%s' refused (only files to /data/...)", m->id, e, dir);
      fail++;
      continue;
    }
    snprintf(src, sizeof(src), MENU_DIR "/%s", e);
    int exists = stat(dst, &st) == 0;
    if(exists && (only_missing || same_content(src, dst))) continue;
    if(exists) {
      char bak[620];
      snprintf(bak, sizeof(bak), "%s.bak", dst);
      unlink(bak);
      rename(dst, bak);
    }
    mkdirs(dir);
    if(copy_file(src, dst)) {
      logf_("menu %s: extra %s -> %s FAILED", m->id, e, dst);
      fail++;
    } else {
      logf_("menu %s: extra %s -> %s%s", m->id, e, dst, exists ? " (old one kept as .bak)" : "");
      (*copied)++;
    }
  }
  return fail;
}


/* at game start: put back missing extra files of the menu chosen for t */
static void
menu_extras_check(const title_t *t) {
  static menu_t menus[MAX_MENUS];
  int nm = load_menus_into(menus, MAX_MENUS);
  for(int i = 0; i < nm; i++) {
    int copied = 0;
    if(strcmp(menus[i].title_id, t->title_id) || !menus[i].extras[0]) continue;
    if(!menu_file_in(t->folder, &menus[i], NULL, 0)) continue;
    install_extras(&menus[i], 1, &copied);
    if(copied) logf_("menu %s: %d missing extra file(s) put back", menus[i].id, copied);
  }
}


/* Make menu `id` (or "none") the one loaded for game `tid`:
   removes every other menu of that game from its folder, copies the chosen
   one and its extra files (one click does everything). */
static int
select_menu(const char *tid, const char *id) {
  title_t *t;
  char path[900], have[300];
  int rc = 0;

  pthread_mutex_lock(&g_lock);
  load_menus();
  if(!(t = find_title(tid))) {
    pthread_mutex_unlock(&g_lock);
    return -1;
  }
  const menu_t *chosen = NULL;
  for(int i = 0; i < g_nmenus; i++) {
    if(!strcmp(g_menus[i].id, id) && !strcmp(g_menus[i].title_id, tid)) chosen = &g_menus[i];
  }
  if(strcmp(id, "none") && !chosen) {
    pthread_mutex_unlock(&g_lock);
    return -1;
  }
  for(int i = 0; i < g_nmenus; i++) {
    const menu_t *m = &g_menus[i];
    if(strcmp(m->title_id, tid) || m == chosen) continue;
    while(menu_file_in(t->folder, m, have, sizeof(have))) {
      snprintf(path, sizeof(path), "%s/%s", t->folder, have);
      if(unlink(path)) break;
      logf_("menu: removed %s from %s", have, t->folder);
    }
  }
  if(chosen && !menu_file_in(t->folder, chosen, NULL, 0)) {
    char src[400];
    struct stat sst;
    snprintf(src, sizeof(src), MENU_DIR "/%s", chosen->file);
    if(stat(src, &sst) && chosen->builtin && !BUILTIN_MENUS[chosen->builtin - 1].url[0]) {
      logf_("menu: %s for %s: file not in " MENU_DIR " yet", chosen->name, tid);
      pthread_mutex_unlock(&g_lock);
      return -1;
    }
    if(stat(src, &sst) && chosen->builtin) {   /* not downloaded yet: fetch it, then come back */
      menu_download_start(chosen);
      logf_("menu: %s for %s: downloading first", chosen->name, tid);
      pthread_mutex_unlock(&g_lock);
      return 0;
    }
    snprintf(path, sizeof(path), "%s/10_%s", t->folder, chosen->file);
    rc = copy_file(src, path);
    logf_("menu: %s for %s %s", chosen->name, tid, rc ? "COPY FAILED" : "selected");
  } else if(!chosen) {
    logf_("menu: no menu for %s", tid);
  }
  if(chosen && !rc) menu_needs_start(chosen->id);
  if(chosen && !rc && chosen->extras[0]) {
    int copied = 0, fail = install_extras(chosen, 0, &copied);
    if(fail) rc = -1;
    notify(TR("AutoInject: %s eingerichtet\n%d Zusatzdatei(en) kopiert%s",
              "AutoInject: %s set up\n%d extra file(s) copied%s"), chosen->name, copied,
           fail ? TR(", Fehler (siehe Protokoll)", ", errors (see log)") : "");
  }
  pthread_mutex_unlock(&g_lock);
  return rc;
}


/* ---------- menu switch per game + auto-activation for new games ----------
   ROOT/automenu.txt:  "alle=an|aus"  (new games: activate their only menu)
                       "<TITLEID>=an" or "<TITLEID>=aus:<menu id>"           */

#define AUTOMENU_FILE ROOT "/automenu.txt"

/* value of key in automenu.txt into out ("" if missing) */
static void
automenu_get(const char *key, char *out, size_t n) {
  char *txt = read_file(AUTOMENU_FILE, NULL), *save = NULL;
  size_t kl = strlen(key);
  out[0] = 0;
  if(!txt) return;
  for(char *l = strtok_r(txt, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
    trim(l);
    if(!strncmp(l, key, kl) && l[kl] == '=') snprintf(out, n, "%s", l + kl + 1);
  }
  free(txt);
}


static void
automenu_set(const char *key, const char *val) {
  char *txt = read_file(AUTOMENU_FILE, NULL), *save = NULL;
  size_t kl = strlen(key), cap = (txt ? strlen(txt) : 0) + 256;
  char *out = malloc(cap);
  if(!out) { free(txt); return; }
  out[0] = 0;
  for(char *l = txt ? strtok_r(txt, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
    trim(l);
    if(!l[0] || (!strncmp(l, key, kl) && l[kl] == '=')) continue;
    strcat(out, l);
    strcat(out, "\n");
  }
  snprintf(out + strlen(out), cap - strlen(out), "%s=%s\n", key, val);
  write_file(AUTOMENU_FILE, out);
  free(out);
  free(txt);
}


/* id of the menu active in game tid's folder ("" if none) */
static void
active_menu(const char *tid, char *out, size_t n) {
  title_t *t;
  out[0] = 0;
  pthread_mutex_lock(&g_lock);
  load_menus();
  if((t = find_title(tid))) {
    for(int i = 0; i < g_nmenus; i++)
      if(!strcmp(g_menus[i].title_id, tid) && menu_file_in(t->folder, &g_menus[i], NULL, 0)) {
        snprintf(out, n, "%s", g_menus[i].id);
        break;
      }
  }
  pthread_mutex_unlock(&g_lock);
}


/* switch the mod menu of game tid on or off */
static void
menu_switch(const char *tid, int on) {
  char cur[48], st[80];
  if(!on) {
    active_menu(tid, cur, sizeof(cur));
    snprintf(st, sizeof(st), "aus:%s", cur);
    automenu_set(tid, st);
    select_menu(tid, "none");
    logf_("menu switch %s: off (was %s)", tid, cur[0] ? cur : "-");
    return;
  }
  /* on: the menu used last time, else the first one of this game */
  char want[48] = "";
  automenu_get(tid, st, sizeof(st));
  pthread_mutex_lock(&g_lock);
  load_menus();
  for(int i = 0; i < g_nmenus; i++) {
    if(strcmp(g_menus[i].title_id, tid)) continue;
    if(!want[0]) snprintf(want, sizeof(want), "%s", g_menus[i].id);
    if(!strncmp(st, "aus:", 4) && !strcmp(st + 4, g_menus[i].id)) {
      snprintf(want, sizeof(want), "%s", g_menus[i].id);
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  automenu_set(tid, "an");
  if(want[0]) select_menu(tid, want);
  logf_("menu switch %s: on (%s)", tid, want[0] ? want : "no menu in the database");
}


/* every 30 s: a game seen for the first time whose database has exactly one
   menu gets it, if "alle=an" */
static void
automenu_apply(void) {
  static title_t titles[MAX_TITLES];
  char all[8], st[80];
  int n;

  automenu_get("alle", all, sizeof(all));
  if(strcmp(all, "an")) return;
  pthread_mutex_lock(&g_lock);
  n = g_ntitles;
  memcpy(titles, g_titles, sizeof(title_t) * n);
  load_menus();
  pthread_mutex_unlock(&g_lock);
  for(int i = 0; i < n; i++) {
    const char *only = NULL;
    int count = 0;
    automenu_get(titles[i].title_id, st, sizeof(st));
    if(st[0]) continue;                 /* the user already decided for this game */
    pthread_mutex_lock(&g_lock);
    for(int k = 0; k < g_nmenus; k++)
      if(!strcmp(g_menus[k].title_id, titles[i].title_id)) { count++; only = g_menus[k].id; }
    char id[48] = "";
    if(count == 1) snprintf(id, sizeof(id), "%s", only);
    pthread_mutex_unlock(&g_lock);
    if(!id[0]) continue;
    automenu_set(titles[i].title_id, "an");
    select_menu(titles[i].title_id, id);
    logf_("menu: %s activated automatically for new game %s", id, titles[i].title_id);
    notify(TR("AutoInject: Mod-Men\xC3\xBC f\xC3\xBCr %s automatisch aktiviert",
              "AutoInject: mod menu for %s activated automatically"), titles[i].title_id);
  }
}


/* value of ?key= in a request line, only safe characters */
static int
query_arg(const char *req, const char *key, char *out, size_t n) {
  char pat[32];
  const char *end = strchr(req, ' ');
  const char *p;
  snprintf(pat, sizeof(pat), "%s=", key);
  if(!end || !(end = strchr(end + 1, ' '))) end = req + strlen(req);
  for(p = req; (p = strstr(p, pat)) && p < end; p++) {
    if(p[-1] != '?' && p[-1] != '&') continue;
    p += strlen(pat);
    size_t k = 0;
    while(p < end && *p != '&' && *p != ' ' && k + 1 < n) out[k++] = *p++;
    out[k] = 0;
    return safe_name(out);
  }
  return 0;
}


static void html_esc(FILE *f, const char *s);

static int running_title(char *tid_out);
#include "json.c"
#include "update.c"
#include "unpack.c"
#include "download.c"

static void
render_menus(FILE *f, const title_t *t) {
  int any = 0, active = 0;
  for(int i = 0; i < g_nmenus; i++) {
    if(strcmp(g_menus[i].title_id, t->title_id)) continue;
    if(!any) {
      char st[80];
      automenu_get(t->title_id, st, sizeof(st));
      int sw = !strcmp(st, "an");
      if(!st[0]) {   /* not decided yet: on if a menu is in the folder */
        for(int k = 0; k < g_nmenus; k++)
          if(!strcmp(g_menus[k].title_id, t->title_id) && menu_file_in(t->folder, &g_menus[k], NULL, 0)) sw = 1;
      }
      fprintf(f, "<div class='menus'><h3>%s "
                 "<a class='btn small%s' href='/automenu?t=%s&on=1'>%s</a>"
                 "<a class='btn small%s' href='/automenu?t=%s&on=0'>%s</a></h3>",
              TR("Mod-Men&uuml;", "Mod menu"),
              sw ? " sel" : " grey", t->title_id, TR("AN", "ON"),
              sw ? " grey" : " sel", t->title_id, TR("AUS", "OFF"));
      if(!sw) fprintf(f, "<p class='ctl'>%s</p>",
                      TR("Aus: in diesem Spiel wird kein Men&uuml; geladen.",
                         "Off: no menu is loaded in this game."));
    }
    any = 1;
    const menu_t *m = &g_menus[i];
    int on = menu_file_in(t->folder, m, NULL, 0);
    active |= on;

    fprintf(f, "<div class='menu%s'><div class='shots'>", on ? " on" : "");
    char imgs[400];
    snprintf(imgs, sizeof(imgs), "%s", m->images);
    int shown = 0;
    for(char *s = strtok(imgs, ","); s; s = strtok(NULL, ",")) {
      if(!strncmp(s, "https://", 8)) {          /* built-in menus: picture from the author's page */
        if(strchr(s, '\'') || strchr(s, '<') || strchr(s, '"')) continue;
        fputs("<img src='", f);
        html_esc(f, s);
        fputs("'>", f);
        shown++;
        continue;
      }
      if(!safe_name(s)) continue;
      fprintf(f, "<img src='/files/%s'>", s);
      shown++;
    }
    if(!shown) fprintf(f, "<img class='icon' src='/icon/%s'>", t->title_id);
    fputs("</div><div class='minfo'><h4>", f);
    html_esc(f, m->name);
    fputs(" <span class='ver'>", f);
    html_esc(f, m->version);
    fputs("</span>", f);
    if(on) fprintf(f, "<span class='badge'>%s</span>", TR("aktiv", "active"));
    fputs("</h4><p>", f);
    const char *desc = g_en && m->desc_en[0] ? m->desc_en : m->desc;
    const char *ctl  = g_en && m->controls_en[0] ? m->controls_en : m->controls;
    html_esc(f, desc);
    fputs("</p>", f);
    if(ctl[0] && strcmp(ctl, "-")) {
      fputs("<p class='ctl'>&#127918; ", f);
      html_esc(f, ctl);
      fputs("</p>", f);
    }
    if(m->needs[0] && strcmp(m->needs, "-")) {
      fprintf(f, "<p class='ctl'>&#128279; %s: ", TR("braucht", "needs"));
      html_esc(f, m->needs);
      fputs("</p>", f);
    }
    if(m->extras[0]) {
      char list[600], *save = NULL;
      int all = 1;
      fprintf(f, "<p class='ctl'>&#128193; %s: ", TR("Zusatzdateien", "Extra files"));
      snprintf(list, sizeof(list), "%s", m->extras);
      for(char *e = strtok_r(list, ";", &save); e; e = strtok_r(NULL, ";", &save)) {
        char *gt = strchr(e, '>'), dst[600];
        struct stat st;
        if(!gt) continue;
        *gt = 0;
        trim(e);
        trim(gt + 1);
        if(extra_target(m, e, gt + 1, dst, sizeof(dst))) continue;
        int there = stat(dst, &st) == 0;
        all &= there;
        fputs("<br><span class='mono'>", f);
        html_esc(f, dst);
        fputs(there ? "</span> &#10003;" : TR("</span> <b>fehlt</b>", "</span> <b>missing</b>"), f);
      }
      if(on && !all)
        fprintf(f, "<br><a class='btn small' href='/menu?t=%s&m=%s'>%s</a>",
                t->title_id, m->id, TR("Zusatzdateien jetzt einrichten", "Set up extra files now"));
      fputs("</p>", f);
    }
    if(m->builtin) {
      const builtin_menu_t *bm = &BUILTIN_MENUS[m->builtin - 1];
      fputs("<p class='ctl'>&#128279; ", f);
      fputs(TR("Quelle: ", "Source: "), f);
      html_esc(f, bm->repo);
      fputs(" &middot; ", f);
      if(!bm->url[0]) {
        fputs(TR("nicht im Paket: beim Autor holen", "not included: get it from the author"), f);
      } else if(bm->license[0]) {
        fputs(TR("Lizenz ", "License "), f);
        html_esc(f, bm->license);
      } else {
        fputs(TR("ohne Lizenzangabe, wird direkt beim Autor geladen",
                 "no license given, downloaded straight from the author"), f);
      }
      fputs("</p>", f);
    }
    char mfile[400];
    struct stat mst;
    snprintf(mfile, sizeof(mfile), MENU_DIR "/%s", m->file);
    int missing = m->builtin && stat(mfile, &mst) != 0;
    int byo = m->builtin && !BUILTIN_MENUS[m->builtin - 1].url[0];
    int need_dl = missing && !byo;
    if(missing && byo && !on) {
      const builtin_menu_t *bm = &BUILTIN_MENUS[m->builtin - 1];
      fputs("<p class='ctl'><b>", f);
      fputs(TR("So bekommst du es: ", "How to get it: "), f);
      fputs("</b>", f);
      fputs(TR("Lade die Datei beim Autor herunter (", "Download the file from its author ("), f);
      html_esc(f, bm->get);
      fputs(TR(") und kopiere sie nach <span class='mono'>" MENU_DIR "/</span>. "
               "AutoInject erkennt sie dann von selbst.",
               ") and copy it to <span class='mono'>" MENU_DIR "/</span>. "
               "AutoInject finds it by itself."), f);
      fputs("</p>", f);
    }
    if(!strcmp(g_dl_status_id, m->id) && g_dl_status[0]) {
      fprintf(f, "<p class='ctl'><b>%s%s</b></p>",
              g_dl_running && !strcmp(g_dl_menu, m->id) ? "&#8987; " : "", g_dl_status);
    }
    if(!on && !(missing && byo) && !(g_dl_running && !strcmp(g_dl_menu, m->id)))
      fprintf(f, "<a class='btn small' href='/menu?t=%s&m=%s'>%s</a>",
              t->title_id, m->id,
              need_dl ? TR("Herunterladen und verwenden", "Download and use")
                      : TR("Dieses Men&uuml; verwenden", "Use this menu"));
    fputs("</div></div>", f);
  }
  (void)active;
  if(any) fputs("</div>", f);
}


/* ---------- web page on :8095 ---------- */

static void
html_esc(FILE *f, const char *s) {
  for(; *s; s++) {
    switch(*s) {
    case '<': fputs("&lt;", f); break;
    case '>': fputs("&gt;", f); break;
    case '&': fputs("&amp;", f); break;
    case '"': fputs("&quot;", f); break;
    default:  fputc(*s, f);
    }
  }
}


static int
running_title(char *tid_out) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t size = 0;
  void *buf;
  int found = 0;

  if(sysctl(mib, 4, NULL, &size, NULL, 0)) return 0;
  size += size / 4;
  if(!(buf = malloc(size))) return 0;
  if(!sysctl(mib, 4, buf, &size, NULL, 0)) {
    for(char *p = buf; p < (char*)buf + size;) {
      struct kinfo_proc *ki = (struct kinfo_proc*)p;
      app_info_t ai;
      if(ki->ki_structsize <= 0) break;
      p += ki->ki_structsize;
      if(strcmp(ki->ki_comm, "eboot.bin")) continue;
      if(sceKernelGetAppInfo(ki->ki_pid, &ai)) continue;
      snprintf(tid_out, 16, "%.9s", ai.title_id);
      found = 1;
      break;
    }
  }
  free(buf);
  return found;
}


/* language: ROOT/language.txt, "de" (default) or "en" */
static void
load_lang(void) {
  char *t = read_file(LANG_FILE, NULL);
  g_en = t && !strncmp(t, "en", 2);
  free(t);
}


/* DE | EN switch at the top right of a page; back = page to return to */
static void
lang_switch(FILE *f, const char *back) {
  fprintf(f, "<div style='position:absolute;top:28px;right:48px;font-size:18px'>"
             "<a class='btn small%s' href='/lang?l=de&b=%s'>Deutsch</a>"
             "<a class='btn small%s' href='/lang?l=en&b=%s'>English</a></div>",
          g_en ? " grey" : "", back[1] ? "boot" : "home",
          g_en ? "" : " grey", back[1] ? "boot" : "home");
}


static void
render_page(FILE *f) {
  static title_t titles[MAX_TITLES];
  char running[16] = "";
  int n;

  pthread_mutex_lock(&g_lock);
  n = g_ntitles;
  memcpy(titles, g_titles, sizeof(title_t) * n);
  load_menus();
  pthread_mutex_unlock(&g_lock);
  running_title(running);

  fputs("<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width'>"
        "<title>AutoInject</title><style>"
        "body{font-family:sans-serif;background:#120f2e;color:#e8e6ff;margin:0;padding:32px 48px}"
        "h1{margin:0 0 4px;font-size:40px}h1 span{color:#5ad8ff}"
        ".sub{color:#9a96c8;margin-bottom:28px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(560px,1fr));gap:16px}"
        ".gicon{width:56px;height:56px;border-radius:10px;float:left;margin-right:14px}"
        ".menus{clear:both;margin-top:14px;border-top:1px solid #3a3480;padding-top:10px}"
        ".menus h3{margin:4px 0 10px;font-size:18px;color:#5ad8ff}"
        ".menu{background:#151236;border-radius:12px;padding:12px;margin-bottom:12px;border:2px solid transparent}"
        ".menu.on{border-color:#4be3a2}"
        ".shots{display:flex;gap:8px;overflow-x:auto}.shots img{height:150px;border-radius:8px}"
        ".shots img.icon{height:110px}"
        ".minfo h4{margin:10px 0 4px;font-size:19px}.ver{color:#9a96c8;font-size:15px;font-weight:normal}"
        ".minfo p{margin:4px 0;font-size:15px;line-height:1.35}.ctl{color:#b9b5ea}"
        ".menu .badge{background:#4be3a2}"
        "a.btn.small{padding:8px 16px;font-size:16px;margin:8px 8px 0 0}"
        "a.btn.grey{background:#3a3672}a.btn.sel{background:#2a5a48}"
        ".card{background:#1e1a4a;border-radius:14px;padding:18px 22px;border:2px solid transparent}"
        ".card.run{border-color:#5ad8ff}"
        ".card h2{margin:0 0 6px;font-size:22px}.tid{color:#9a96c8;font-size:15px}"
        "ul{margin:10px 0 0;padding-left:20px}li{margin:3px 0;font-family:monospace;font-size:16px}"
        ".badge{display:inline-block;background:#5ad8ff;color:#120f2e;border-radius:6px;padding:1px 8px;font-size:14px;margin-left:8px}"
        "a.btn{display:inline-block;background:#5a3be0;color:#fff;text-decoration:none;padding:12px 22px;border-radius:10px;margin:0 10px 24px 0;font-size:18px}"
        "pre{background:#0b0920;padding:16px;border-radius:12px;font-size:14px;white-space:pre-wrap;max-height:420px;overflow:auto}"
        "</style></head><body>", f);
  if(g_dl_running) fputs("<meta http-equiv='refresh' content='3'>", f);   /* show the download progress */
  fprintf(f, TR("<h1>&#9889; Auto<span>Inject</span></h1>"
                "<div class='sub'>Version " VERSION " &middot; %d Spiele-Ordner in " ROOT
                " &middot; Payloads werden geladen, sobald das Spiel fertig geladen hat"
                " (einstellungen.txt im Spiele-Ordner)</div>",
                "<h1>&#9889; Auto<span>Inject</span></h1>"
                "<div class='sub'>Version " VERSION " &middot; %d game folders in " ROOT
                " &middot; payloads are loaded once the game has finished loading"
                " (einstellungen.txt in the game folder)</div>"), n);
  lang_switch(f, "/");
  {
    char all[8];
    automenu_get("alle", all, sizeof(all));
    int a = !strcmp(all, "an");
    fprintf(f, "<div class='sub'>%s "
               "<a class='btn small%s' href='/automenu?alle=an'>%s</a>"
               "<a class='btn small%s' href='/automenu?alle=aus'>%s</a></div>",
            TR("Mod-Men&uuml; f&uuml;r neue Spiele automatisch aktivieren (nur wenn es genau eins gibt):",
               "Activate the mod menu for new games automatically (only if there is exactly one):"),
            a ? " sel" : " grey", TR("AN", "ON"), a ? " grey" : " sel", TR("AUS", "OFF"));
  }
  fprintf(f, "<a class='btn' href='/scan'>%s</a>"
             "<a class='btn' href='/'>%s</a>"
             "<a class='btn' href='/boot'>BootManager</a>",
          TR("Ordner neu scannen", "Rescan folders"), TR("Aktualisieren", "Refresh"));

  fputs("<div class='grid'>", f);
  for(int i = 0; i < n; i++) {
    const char *name = strrchr(titles[i].folder, '/') + 1;
    char *files[MAX_PAYLOADS];
    int nf = 0;
    DIR *d;
    struct dirent *de;

    if((d = opendir(titles[i].folder))) {
      while((de = readdir(d)) && nf < MAX_PAYLOADS) {
        if(is_payload(de->d_name)) files[nf++] = strdup(de->d_name);
      }
      closedir(d);
    }
    qsort(files, nf, sizeof(char*), cmp_str);

    int run = (titles[i].injected_pid > 0 && game_alive(titles[i].injected_pid)) ||
              !strcmp(running, titles[i].title_id);
    fprintf(f, "<div class='card%s%s' id='c-%s'><img class='gicon' src='/icon/%s'><h2>",
            run ? " run" : "", nf ? "" : " empty", titles[i].title_id, titles[i].title_id);
    html_esc(f, name);
    if(run) fprintf(f, "<span class='badge'>%s</span>", TR("l&auml;uft", "running"));
    fprintf(f, "</h2><div class='tid'>%s &middot; %d Payload(s)</div>",
            titles[i].title_id, nf);
    if(nf) {
      fputs("<ul>", f);
      for(int k = 0; k < nf; k++) {
        fputs("<li>", f);
        html_esc(f, files[k]);
        fputs("</li>", f);
        free(files[k]);
      }
      fputs("</ul>", f);
    }
    render_menus(f, &titles[i]);
    fputs("</div>", f);
  }
  fprintf(f, "</div><h2>%s</h2><pre>", TR("Protokoll", "Log"));

  size_t len;
  char *log = read_file(LOG_FILE, &len);
  if(log) {
    const char *start = len > 6000 ? log + len - 6000 : log;
    html_esc(f, start);
    free(log);
  }
  fputs("</pre></body></html>", f);
}


static void*
web_thread(void *arg) {
  struct sockaddr_in sa;
  int srv, one = 1;

  (void)arg;
  if((srv = socket(AF_INET, SOCK_STREAM, 0)) < 0) return NULL;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(WEB_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if(bind(srv, (struct sockaddr*)&sa, sizeof(sa)) || listen(srv, 8)) {
    logf_("web page: port %d busy", WEB_PORT);
    close(srv);
    return NULL;
  }

  for(;;) {
    char req[1024];
    int c = accept(srv, NULL, NULL);
    if(c < 0) continue;

    ssize_t r = read(c, req, sizeof(req) - 1);
    req[r > 0 ? r : 0] = 0;

    int boot_page = !strncmp(req, "GET /boot", 9);
    if(!strncmp(req, "GET /boot/run", 13)) {
      if(!g_boot_running) {
        pthread_t th;
        g_boot_running = 1;
        pthread_create(&th, NULL, boot_thread, NULL);
        sleep(1);
      }
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /boot\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }
    /* BootManager setup: GET /boot/set?r=<role>&on=0|1, GET /boot/starter */
    if(!strncmp(req, "GET /boot/set?", 14) || !strncmp(req, "GET /boot/starter", 17)) {
      char role[32], on[4];
      if(!strncmp(req, "GET /boot/starter", 17)) boot_starter_start();
      else if(query_arg(req, "r", role, sizeof(role)) && query_arg(req, "on", on, sizeof(on)))
        boot_setup_set(role, on[0] == '1');
      sleep(1);
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /boot\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }
    if(!strncmp(req, "GET /update/run", 15)) {
      if(!g_upd_running) {
        pthread_t th;
        if(!pthread_create(&th, NULL, update_thread, (void*)1)) pthread_detach(th);
        sleep(1);
      }
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /boot\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }
    /* language switch: GET /lang?l=de|en&b=home|boot */
    if(!strncmp(req, "GET /lang?", 10)) {
      char l[8] = "", b[8] = "";
      if(query_arg(req, "l", l, sizeof(l)) && (!strcmp(l, "de") || !strcmp(l, "en"))) {
        write_file(LANG_FILE, l);
        load_lang();
        logf_("language: %s", l);
      }
      query_arg(req, "b", b, sizeof(b));
      const char *redir = !strcmp(b, "boot") ?
        "HTTP/1.1 303 See Other\r\nLocation: /boot\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" :
        "HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }
    /* menu switch: GET /automenu?t=<TITLEID>&on=0|1  or  ?alle=an|aus */
    if(!strncmp(req, "GET /automenu?", 14)) {
      char tid[16], on[4], all[8];
      if(query_arg(req, "t", tid, sizeof(tid)) && query_arg(req, "on", on, sizeof(on)))
        menu_switch(tid, on[0] == '1');
      else if(query_arg(req, "alle", all, sizeof(all)) && (!strcmp(all, "an") || !strcmp(all, "aus"))) {
        automenu_set("alle", all);
        logf_("menu: new games %s", all);
        automenu_apply();
      }
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }
    if(!strncmp(req, "GET /scan", 9)) {
      pthread_mutex_lock(&g_lock);
      scan_folders();
      create_game_folders();
      pthread_mutex_unlock(&g_lock);
      automenu_apply();
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }

    /* mod menu database for Payload Manager (Quelle: http://127.0.0.1:8095/menus.json),
       and the file a built-in menu download needs right now (downloads.json) */
    if(!strncmp(req, "GET /menus.json", 15) || !strncmp(req, "GET /icons.json", 15) ||
       !strncmp(req, "GET /downloads.json", 19)) {
      size_t jl = 0;
      char *js = NULL;
      if(!strncmp(req, "GET /menus.json", 15)) {
        js = read_file(ROOT "/menus.json", &jl);
      } else if(req[5] == 'd' && (js = malloc(2048))) {
        downloads_json(js, 2048);
        jl = strlen(js);
      }
      const char *txt = js ? js : (req[5] == 'i' ? "{}" :
                        "{\"name\":\"Mod Menus\",\"payloads\":[]}");
      if(!js) jl = strlen(txt);
      char jh[256];
      int n = snprintf(jh, sizeof(jh),
                       "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                       "Content-Length: %zu\r\nCache-Control: no-store\r\n"
                       "Connection: close\r\n\r\n", jl);
      write(c, jh, n);
      for(size_t off = 0; off < jl; ) {
        ssize_t w = write(c, txt + off, jl - off);
        if(w <= 0) break;
        off += w;
      }
      free(js);
      close(c);
      continue;
    }

    /* choose the mod menu of a game: GET /menu?t=<TITLEID>&m=<menu id|none> */
    if(!strncmp(req, "GET /menu?", 10)) {
      char tid[16], mid[48];
      if(query_arg(req, "t", tid, sizeof(tid)) && query_arg(req, "m", mid, sizeof(mid))) {
        if(!strcmp(mid, "none")) {
          menu_switch(tid, 0);
        } else {
          automenu_set(tid, "an");
          select_menu(tid, mid);
        }
      }
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }

    /* cheats moved to CheatRunner: old /cheat and /mod links go to the start page */
    if(!strncmp(req, "GET /cheat", 10) || !strncmp(req, "GET /mod", 8)) {
      const char *redir = "HTTP/1.1 303 See Other\r\nLocation: /\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n";
      write(c, redir, strlen(redir));
      close(c);
      continue;
    }

    /* game icon: GET /icon/<TITLEID> */
    if(!strncmp(req, "GET /icon/", 10)) {
      char tid[16] = "", ipath[128];
      int k = 0;
      for(const char *p = req + 10; *p && *p != ' ' && k < 15; p++) tid[k++] = *p;
      tid[k] = 0;
      size_t il = 0;
      char *ib = NULL;
      if(safe_name(tid)) {
        snprintf(ipath, sizeof(ipath), "/user/appmeta/%s/icon0.png", tid);
        ib = read_file(ipath, &il);
        if(!ib) {
          snprintf(ipath, sizeof(ipath), "/system_data/priv/appmeta/%s/icon0.png", tid);
          ib = read_file(ipath, &il);
        }
      }
      char ih[200];
      int n = ib ? snprintf(ih, sizeof(ih), "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n"
                            "Content-Length: %zu\r\nCache-Control: max-age=3600\r\n"
                            "Connection: close\r\n\r\n", il)
                 : snprintf(ih, sizeof(ih), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                            "Connection: close\r\n\r\n");
      write(c, ih, n);
      for(size_t off = 0; ib && off < il; ) {
        ssize_t w = write(c, ib + off, il - off);
        if(w <= 0) break;
        off += w;
      }
      free(ib);
      close(c);
      continue;
    }

    /* payload files and pictures of the menu database:
       GET /files/<name> -> ROOT/menus/<name> */
    if(!strncmp(req, "GET /files/", 11)) {
      char name[200], fpath[300];
      int k = 0;
      for(const char *p = req + 11; *p && *p != ' ' && *p != '?' && k < (int)sizeof(name) - 1; p++)
        name[k++] = *p;
      name[k] = 0;
      size_t fl = 0;
      char *fb = NULL;
      if(name[0] && name[0] != '.' && !strchr(name, '/') && !strchr(name, '\\') &&
         !strstr(name, "..") && !strchr(name, '%')) {
        snprintf(fpath, sizeof(fpath), ROOT "/menus/%s", name);
        fb = read_file(fpath, &fl);
      }
      const char *ext = strrchr(name, '.'), *ctype = "application/octet-stream";
      if(ext && (!strcasecmp(ext, ".jpg") || !strcasecmp(ext, ".jpeg"))) ctype = "image/jpeg";
      else if(ext && !strcasecmp(ext, ".png")) ctype = "image/png";
      char fh[256];
      int n = fb ? snprintf(fh, sizeof(fh),
                            "HTTP/1.1 200 OK\r\nContent-Type: %s\r\n"
                            "Content-Length: %zu\r\nConnection: close\r\n\r\n", ctype, fl)
                 : snprintf(fh, sizeof(fh),
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                            "Connection: close\r\n\r\n");
      write(c, fh, n);
      for(size_t off = 0; fb && off < fl; ) {
        ssize_t w = write(c, fb + off, fl - off);
        if(w <= 0) break;
        off += w;
      }
      free(fb);
      close(c);
      continue;
    }

    char *body = NULL;
    size_t blen = 0;
    FILE *mf = fopen(ROOT "/.page.tmp", "w");
    if(mf) {
      if(boot_page) render_boot_page(mf);
      else          render_page(mf);
      fclose(mf);
      body = read_file(ROOT "/.page.tmp", &blen);
      unlink(ROOT "/.page.tmp");
    }
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                      "Content-Length: %zu\r\nCache-Control: no-store\r\n"
                      "Connection: close\r\n\r\n", blen);
    write(c, hdr, hl);
    size_t off = 0;
    while(body && off < blen) {
      ssize_t w = write(c, body + off, blen - off);
      if(w <= 0) break;
      off += w;
    }
    free(body);
    close(c);
  }
  return NULL;
}


int
main(void) {
  time_t last_scan = 0;
  pthread_t web;

  signal(SIGPIPE, SIG_IGN);
  load_lang();

  if(single_instance() < 0) {
    notify("%s", TR("AutoInject laeuft bereits", "AutoInject is already running"));
    return 0;
  }

  mkdir(ROOT, 0777);
  logf_("AutoInject " VERSION " starting, pid %d, firmware %s (raw 0x%08x)", getpid(), fw_text(),
        kernel_get_fw_version());
  write_readme();
  scan_folders();
  create_game_folders();
  pthread_create(&web, NULL, web_thread, NULL);
  boot_start();

  logf_("AutoInject " VERSION " started, %d game folder(s)", g_ntitles);
  notify(TR("AutoInject " VERSION " aktiv\n%d Spiele-Ordner in " ROOT,
            "AutoInject " VERSION " active\n%d game folders in " ROOT), g_ntitles);

  for(;;) {
    time_t now = time(NULL);
    if(now - last_scan >= 30) {
      pthread_mutex_lock(&g_lock);
      scan_folders();
      create_game_folders();
      pthread_mutex_unlock(&g_lock);
      automenu_apply();
      last_scan = now;
    }
    check_running_games();
    sleep(2);
  }
  return 0;
}
