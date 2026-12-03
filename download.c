/* SPDX-License-Identifier: GPL-3.0-or-later
   AutoInject - Copyright (C) 2026 the AutoInject authors. See LICENSE. */

/* download.c - built-in menus (builtin_menus.h): download on the first click.
   Included from main.c after update.c (needs pm_fetch, url_enc, ujs).

   AutoInject itself cannot speak HTTPS, the Payload Manager can. So AutoInject
   offers the one file it needs as a repository at
   http://127.0.0.1:8095/downloads.json, lets the Payload Manager install it
   (as "<id>.bin", the Payload Manager only accepts payload extensions), takes
   the file out of the Payload Manager's slot and removes the slot again.
   A file is only used if its SHA-256 equals the one in builtin_menus.h:
   a changed or swapped file on the author's page is refused. */

#define DL_SOURCE "http://127.0.0.1:8095/downloads.json"

/* g_dl_running, g_dl_menu, g_dl_status, g_dl_status_id: declared in main.c */
static char g_dl_pmid[64];        /* id offered in downloads.json */
static char g_dl_url[600];


/* GET /downloads.json: the file being downloaded right now (or nothing) */
static void
downloads_json(char *out, size_t n) {
  if(g_dl_running && g_dl_url[0]) {
    snprintf(out, n,
             "{\"name\":\"AutoInject downloads\",\"payloads\":[{\"id\":\"%s\",\"name\":\"%s\","
             "\"filename\":\"%s.bin\",\"url\":\"%s\",\"source\":\"%s\",\"source_direct\":\"%s\","
             "\"version\":\"1\",\"description\":\"AutoInject menu download\",\"category\":\"Games\","
             "\"author\":\"AutoInject\",\"last_update\":\"2026-12-02\"}]}",
             g_dl_pmid, g_dl_pmid, g_dl_pmid, g_dl_url, g_dl_url, g_dl_url);
  } else {
    snprintf(out, n, "{\"name\":\"AutoInject downloads\",\"payloads\":[]}");
  }
}


static void
dl_status(const char *id, const char *de, const char *en) {
  snprintf(g_dl_status_id, sizeof(g_dl_status_id), "%s", id);
  snprintf(g_dl_status, sizeof(g_dl_status), "%s", TR(de, en));
  logf_("download %s: %s", id, en);
}


/* remove the Payload Manager slot folder of file `path` */
static void
dl_remove_slot(const char *path) {
  char dir[600], p[900];
  DIR *d;
  struct dirent *de;
  snprintf(dir, sizeof(dir), "%s", path);
  char *slash = strrchr(dir, '/');
  if(!slash || !strstr(dir, "/pldmgr/payloads/repo/aidl-")) return;   /* only our own slots */
  *slash = 0;
  if(!(d = opendir(dir))) return;
  while((de = readdir(d))) {
    if(de->d_name[0] == '.') continue;
    snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
    unlink(p);
  }
  closedir(d);
  rmdir(dir);
}


/* let the Payload Manager download b->url; returns the bytes (malloc'd) or NULL */
static uint8_t*
dl_fetch(const builtin_menu_t *b, size_t *len) {
  char path[1400], esrc[200], eid[160];
  int code;
  char *r;

  snprintf(g_dl_pmid, sizeof(g_dl_pmid), "aidl-%s", b->id);
  snprintf(g_dl_url, sizeof(g_dl_url), "%s", b->url);
  url_enc(DL_SOURCE, esrc, sizeof(esrc));
  url_enc(g_dl_pmid, eid, sizeof(eid));

  dl_status(b->id, "Payload Manager l&auml;dt herunter...", "Payload Manager is downloading...");
  snprintf(path, sizeof(path), "/sources_add?url=%s", esrc);
  free(pm_fetch("POST", path, &code));          /* 400 "already added" is fine */
  if(!code) {
    dl_status(b->id, "FEHLER: Payload Manager antwortet nicht", "ERROR: Payload Manager does not answer");
    return NULL;
  }
  free(pm_fetch("POST", "/repository_refresh", &code));
  snprintf(path, sizeof(path), "/repository_install?id=%s&source_url=%s", eid, esrc);
  r = pm_fetch("POST", path, &code);
  logf_("download %s: install HTTP %d %.200s", b->id, code, r ? r : "");
  free(r);
  if(code != 200) {
    dl_status(b->id, "FEHLER: Download fehlgeschlagen (Internet?)", "ERROR: download failed (internet?)");
    return NULL;
  }

  /* where did it go? */
  char *t = pm_fetch("GET", "/list_payloads", &code), file[600] = "";
  jv_t inst;
  if(t && js_value(t, &inst, 0)) {
    jv_t *it = jget(&inst, "items");
    for(int k = 0; it && it->type == J_ARR && k < it->n; k++)
      if(!strcmp(ujs(&it->kids[k], "id"), g_dl_pmid) && !strcmp(ujs(&it->kids[k], "source_url"), DL_SOURCE))
        snprintf(file, sizeof(file), "%s", ujs(&it->kids[k], "path"));
    jv_free(&inst);
  }
  free(t);
  if(!file[0]) {
    dl_status(b->id, "FEHLER: Datei nicht im Payload Manager", "ERROR: file not in the Payload Manager");
    return NULL;
  }
  uint8_t *data = (uint8_t*)read_file(file, len);
  dl_remove_slot(file);
  return data;
}


static int
dl_write(const char *name, const uint8_t *data, size_t len) {
  char path[400];
  mkdir(MENU_DIR, 0777);
  snprintf(path, sizeof(path), MENU_DIR "/%s", name);
  FILE *f = fopen(path, "wb");
  if(!f) return -1;
  size_t w = fwrite(data, 1, len, f);
  fclose(f);
  if(w != len) { unlink(path); return -1; }
  return 0;
}


/* the part of a download that is `inner` (or all of it), checked against sha */
static int
dl_piece(const builtin_menu_t *b, const uint8_t *all, size_t alen, const char *inner,
         const char *sha, const char *name) {
  uint8_t *piece = (uint8_t*)all;
  size_t plen = alen;
  char hex[65];
  int rc;

  if(inner && inner[0] && zip_extract(all, alen, inner, &piece, &plen)) {
    dl_status(b->id, "FEHLER: Datei nicht im Archiv", "ERROR: file not in the archive");
    return -1;
  }
  sha256_hex(piece, plen, hex);
  if(strcmp(hex, sha)) {
    logf_("download %s: %s has SHA-256 %s, expected %s", b->id, name, hex, sha);
    dl_status(b->id, "FEHLER: Pr&uuml;fsumme stimmt nicht, Datei wurde ver&auml;ndert. Nicht installiert.",
              "ERROR: checksum mismatch, the file was changed. Not installed.");
    rc = -1;
  } else {
    rc = dl_write(name, piece, plen);
    if(rc) dl_status(b->id, "FEHLER: kann nicht speichern", "ERROR: cannot save");
  }
  if(piece != all) free(piece);
  return rc;
}


static void*
dl_thread(void *arg) {
  const builtin_menu_t *b = &BUILTIN_MENUS[(intptr_t)arg];
  size_t len = 0;
  uint8_t *data = dl_fetch(b, &len);
  int ok = 0;

  if(data) {
    ok = !dl_piece(b, data, len, b->inner, b->sha, b->file);
    for(int i = 0; ok && i < 4 && b->extras[i].src; i++) {
      char stored[200];
      const builtin_extra_t *x = &b->extras[i];
      snprintf(stored, sizeof(stored), "%s__%s", b->id, x->name);
      if(strncmp(x->src, "zip:", 4)) {   /* only parts of the same archive are supported */
        dl_status(b->id, "FEHLER: Zusatzdatei nicht unterst&uuml;tzt", "ERROR: extra file not supported");
        ok = 0;
        break;
      }
      ok = !dl_piece(b, data, len, x->src + 4, x->sha, stored);
    }
    free(data);
  }
  g_dl_url[0] = 0;
  if(ok) {
    dl_status(b->id, "heruntergeladen und gepr&uuml;ft", "downloaded and verified");
    g_dl_running = 0;
    select_menu(b->tid, b->id);   /* now the files are there: install as usual */
  } else {
    notify(TR("AutoInject: %s konnte nicht geladen werden", "AutoInject: could not download %s"), b->name);
    g_dl_running = 0;
  }
  return NULL;
}


/* start downloading built-in menu m (called by select_menu, g_lock held) */
static void
menu_download_start(const menu_t *m) {
  pthread_t th;
  if(g_dl_running || m->builtin <= 0 || !BUILTIN_MENUS[m->builtin - 1].url[0]) return;
  g_dl_running = 1;
  snprintf(g_dl_menu, sizeof(g_dl_menu), "%s", m->id);
  dl_status(m->id, "wird gestartet...", "starting...");
  if(pthread_create(&th, NULL, dl_thread, (void*)(intptr_t)(m->builtin - 1))) {
    g_dl_running = 0;
    return;
  }
  pthread_detach(th);
}


/* ---------- bring-your-own packages (e.g. the Leonida zip from Ko-fi) ----------
   A zip in menus/ matching a built-in menu's `pkg` is unpacked once: entries
   with target "menus" go to menus/, others to their /data/ folder (only when
   that file is missing, so the user's own changes stay). Then the zip is
   renamed to "<name>.installed". */

static const builtin_menu_t*
builtin_by_id(const char *id) {
  for(size_t b = 0; b < N_BUILTIN_MENUS; b++)
    if(!strcmp(BUILTIN_MENUS[b].id, id)) return &BUILTIN_MENUS[b];
  return NULL;
}


static void
menu_pkg_unpack(void) {
  for(size_t b = 0; b < N_BUILTIN_MENUS; b++) {
    const builtin_menu_t *bm = &BUILTIN_MENUS[b];
    char zname[256] = "", zpath[400];
    time_t zt = 0;
    DIR *d;
    struct dirent *de;
    struct stat st;

    if(!bm->pkg[0] || !(d = opendir(MENU_DIR))) continue;
    while((de = readdir(d))) {
      char fp[400];
      if(fnmatch(bm->pkg, de->d_name, FNM_CASEFOLD)) continue;
      snprintf(fp, sizeof(fp), MENU_DIR "/%s", de->d_name);
      if(stat(fp, &st) || (zname[0] && st.st_mtime <= zt)) continue;
      zt = st.st_mtime;
      snprintf(zname, sizeof(zname), "%s", de->d_name);
    }
    closedir(d);
    if(!zname[0]) continue;

    size_t zlen = 0;
    snprintf(zpath, sizeof(zpath), MENU_DIR "/%s", zname);
    uint8_t *zip = (uint8_t*)read_file(zpath, &zlen);
    int got_main = 0, n = 0;
    char specs[600], *save = NULL;
    if(!zip) continue;
    snprintf(specs, sizeof(specs), "%s", bm->pkg_files);
    for(char *sp = strtok_r(specs, ";", &save); sp; sp = strtok_r(NULL, ";", &save)) {
      char *gt = strchr(sp, '>');
      uint8_t *data;
      size_t dlen;
      if(!gt) continue;
      *gt = 0;
      const char *dest = gt + 1;
      if(zip_extract(zip, zlen, sp, &data, &dlen)) {
        logf_("package %s: %s not in %s", bm->id, sp, zname);
        continue;
      }
      const char *base = strrchr(g_zip_hit, '/');
      base = base ? base + 1 : g_zip_hit;
      char out[600];
      int is_main = !strcmp(dest, "menus");
      if(is_main) {
        snprintf(out, sizeof(out), MENU_DIR "/%s", base);
      } else if(!strncmp(dest, "/data/", 6) && !strstr(dest, "..")) {
        mkdirs(dest);
        snprintf(out, sizeof(out), "%s%s%s", dest, dest[strlen(dest) - 1] == '/' ? "" : "/", base);
      } else {
        free(data);
        continue;
      }
      if(is_main || stat(out, &st)) {
        FILE *f = fopen(out, "wb");
        size_t w = f ? fwrite(data, 1, dlen, f) : 0;
        if(f) fclose(f);
        if(w == dlen) {
          logf_("package %s: %s -> %s", bm->id, base, out);
          n++;
          got_main |= is_main;
        } else {
          unlink(out);
          logf_("package %s: cannot write %s", bm->id, out);
        }
      }
      free(data);
    }
    free(zip);
    if(got_main) {
      char done[460];
      snprintf(done, sizeof(done), "%s.installed", zpath);
      rename(zpath, done);
      notify(TR("AutoInject: %s ausgepackt (%d Datei(en))", "AutoInject: %s unpacked (%d file(s))"), bm->name, n);
    }
  }
}


/* ---------- payloads a menu needs (e.g. Leonida needs ps5debug-NG) ----------
   On activating the menu: install it through the Payload Manager if it is
   missing, switch it on in boot.txt (BootManager loads it at every console
   start) and load it now if it is not running. */

static char g_need[96];
static volatile int g_need_running;

static int
boot_txt_enable(const char *role) {
  char *txt = read_file(BOOT_FILE, NULL), *save = NULL;
  size_t cap = (txt ? strlen(txt) : 0) + 128;
  char *out = malloc(cap);
  int found = 0, changed = 0;
  if(!out) { free(txt); return 0; }
  out[0] = 0;
  for(char *l = txt ? strtok_r(txt, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
    char t[256];
    snprintf(t, sizeof(t), "%s", l);
    trim(t);
    if(!strcmp(t, role)) found = 1;
    else if(t[0] == '#' && !strcmp(t + 1, role) && !found) {
      snprintf(t, sizeof(t), "%s", role);   /* "#ps5debug" -> "ps5debug" */
      l = t;
      found = changed = 1;
    }
    strcat(out, l);
    strcat(out, "\n");
  }
  if(!found) {
    snprintf(out + strlen(out), cap - strlen(out), "%s\n", role);
    changed = 1;
  }
  if(changed) write_file(BOOT_FILE, out);
  free(out);
  free(txt);
  return changed;
}


/* Installs pmid through the Payload Manager unless a payload of this role is
   already installed. 0 = installed (before or now). */
static int
pm_install_role(const char *pmid, const char *role) {
  const role_t *r = NULL;
  char path[600], file[160];
  int code;

  if(resolve_payload(role, path, sizeof(path), file, sizeof(file), &r)) {
    char *t = pm_fetch("GET", "/repository_payloads", &code), src[600] = "";
    jv_t repo;
    if(t && js_value(t, &repo, 0)) {
      jv_t *srcs = jget(&repo, "sources");
      for(int s = 0; srcs && srcs->type == J_ARR && s < srcs->n && !src[0]; s++) {
        jv_t *pl = jget(&srcs->kids[s], "payloads");
        for(int k = 0; pl && pl->type == J_ARR && k < pl->n; k++)
          if(!strcmp(ujs(&pl->kids[k], "id"), pmid)) {
            snprintf(src, sizeof(src), "%s", ujs(&srcs->kids[s], "url"));
            break;
          }
      }
      jv_free(&repo);
    }
    free(t);
    if(!src[0]) {
      logf_("install: %s is in no Payload Manager source", pmid);
      notify(TR("AutoInject: %s fehlt und ist in keiner Payload-Manager-Quelle",
                "AutoInject: %s is missing and in no Payload Manager source"), pmid);
      return -1;
    }
    char eid[160], esrc[700], req[1000];
    url_enc(pmid, eid, sizeof(eid));
    url_enc(src, esrc, sizeof(esrc));
    snprintf(req, sizeof(req), "/repository_install?id=%s&source_url=%s", eid, esrc);
    char *res = pm_fetch("POST", req, &code);
    logf_("install: %s -> HTTP %d %.150s", pmid, code, res ? res : "");
    free(res);
    if(code != 200) {
      notify(TR("AutoInject: %s konnte nicht installiert werden", "AutoInject: could not install %s"), pmid);
      return -1;
    }
  }
  return 0;
}


static void*
need_thread(void *arg) {
  char pmid[64], role[32];
  const char *gt = strchr(g_need, '>');
  const role_t *r = NULL;

  (void)arg;
  snprintf(pmid, sizeof(pmid), "%.*s", gt ? (int)(gt - g_need) : 0, g_need);
  snprintf(role, sizeof(role), "%s", gt ? gt + 1 : "");
  for(int i = 0; i < NROLES; i++) if(!strcmp(g_roles[i].id, role)) r = &g_roles[i];
  if(!pmid[0] || !r) { g_need_running = 0; return NULL; }

  /* 1. installed? else from whichever repository offers it */
  if(pm_install_role(pmid, role)) { g_need_running = 0; return NULL; }

  /* 2. BootManager loads it at every console start */
  if(boot_txt_enable(role)) logf_("needs: %s switched on in boot.txt", role);

  /* 3. running? else load the missing payloads now */
  if(!(r->port && port_open(r->port)) && !g_boot_running) {
    pthread_t th;
    logf_("needs: %s not running, BootManager loads it now", role);
    g_boot_running = 1;
    if(!pthread_create(&th, NULL, boot_thread, NULL)) pthread_detach(th);
    else g_boot_running = 0;
  }
  g_need_running = 0;
  return NULL;
}


/* called by select_menu (g_lock held): only starts the thread */
static void
menu_needs_start(const char *id) {
  const builtin_menu_t *bm = builtin_by_id(id);
  pthread_t th;
  if(!bm || !bm->pld[0] || g_need_running) return;
  g_need_running = 1;
  snprintf(g_need, sizeof(g_need), "%s", bm->pld);
  if(pthread_create(&th, NULL, need_thread, NULL)) g_need_running = 0;
  else pthread_detach(th);
}


/* ---------- BootManager setup: choose payloads with a click ----------
   Switching one on that is not installed installs it through the Payload
   Manager first (need_thread), so a new user never has to edit boot.txt. */

typedef struct {
  const char *role;   /* boot.txt name (g_roles) */
  const char *pmid;   /* Payload Manager repository id, NULL = local only */
  const char *de, *en;
} setup_t;

static const setup_t g_setup[] = {
  {"etahen",          "etahen",               "Homebrew-Erweiterung: Debug-Einstellungen, Homebrew-Starter, Plugins",
                                              "Homebrew extension: debug settings, homebrew launcher, plugins"},
  {"shadowmountplus", "shadowmountplus",      "Bindet Spiel-Abbilder vom Speicher ein",
                                              "Mounts game images from storage"},
  {"nanodns",         "nanodns",              "Lokaler DNS, sperrt Sony-Update-Server",
                                              "Local DNS that blocks Sony update servers"},
  {"pkgmgr",          "pkg-manager",          "Installiert PKG-Dateien",
                                              "Installs PKG files"},
  {"webfm",           "ps5-web-file-manager", "Dateimanager im Browser",
                                              "File manager in the browser"},
  {"ftpsrv",          "ftpsrv",               "FTP-Server (Port 2121) f&uuml;r Dateien vom PC",
                                              "FTP server (port 2121) for files from your PC"},
  {"cheatrunner",     "cheatrunner",          "Cheats und Spiel-Patches",
                                              "Cheats and game patches"},
  {"garlic",          "garlic-savemgr",       "Spielst&auml;nde sichern und zur&uuml;ckspielen",
                                              "Back up and restore saves"},
  {"ps5debug",        "ps5debug-ng",          "Debugger (Port 744), n&ouml;tig f&uuml;r Leonida",
                                              "Debugger (port 744), needed by Leonida"},
  {"ps5library",      NULL,                   "Spielebibliothek-Kachel",
                                              "Game library tile"},
  {"titan",           NULL,                   "TITAN-CORE",
                                              "TITAN-CORE"},
  {"noupdate",        NULL,                   "Blockiert System-Updates",
                                              "Blocks system updates"},
  {"ps5upload",       "ps5upload",            "Verbindung zur PC-App ps5upload",
                                              "Connection to the ps5upload PC app"},
};
#define NSETUP (int)(sizeof(g_setup) / sizeof(g_setup[0]))

/* Basic set, as the 2026 jailbreak guides set up a console after the
   exploit (kstuff and elfldr come from the Payload Manager itself):
   ShadowMountPlus for game images, etaHEN as the homebrew base, a PKG
   installer and a file manager to get files onto the console. */
static const char *g_starter[] = {"shadowmountplus", "etahen", "pkgmgr", "webfm"};
#define NSTARTER (int)(sizeof(g_starter) / sizeof(g_starter[0]))
static volatile int g_starter_running;


/* 1 if role is switched on (a line without #) in boot.txt text */
static int
boot_txt_has(const char *txt, const char *role) {
  size_t n = strlen(role);
  for(const char *p = txt; p && *p; ) {
    const char *e = strchr(p, '\n');
    size_t len = e ? (size_t)(e - p) : strlen(p);
    while(len && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
    while(len && (*p == ' ' || *p == '\t')) { p++; len--; }
    if(len == n && !strncmp(p, role, n)) return 1;
    p = e ? e + 1 : NULL;
  }
  return 0;
}


/* "role" -> "#role"; returns 1 if boot.txt changed */
static int
boot_txt_disable(const char *role) {
  char *txt = read_file(BOOT_FILE, NULL), *save = NULL;
  char *out;
  int changed = 0;
  if(!txt) return 0;
  if(!(out = malloc(strlen(txt) + 64))) { free(txt); return 0; }
  out[0] = 0;
  for(char *l = strtok_r(txt, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
    char t[256];
    snprintf(t, sizeof(t), "%s", l);
    trim(t);
    if(!strcmp(t, role)) { strcat(out, "#"); strcat(out, t); changed = 1; }
    else strcat(out, l);
    strcat(out, "\n");
  }
  if(changed) write_file(BOOT_FILE, out);
  free(out);
  free(txt);
  return changed;
}


/* ---------- what fits this firmware ----------
   The etaHEN in the Payload Manager repository (official 2.5B) is not
   confirmed on 11.00-13.60. There the community build is used, which is
   not in any Payload Manager source: bring your own, like Leonida. */
#define ETAHEN_COMMUNITY_URL "https://github.com/GronedWaffel/etahen-11.00-13.60/releases"

static int
fw_needs_community_etahen(void) {
  unsigned fw = fw_code();
  return fw >= 0x1100 && fw <= 0x1360;
}

static int
etahen_installed(void) {
  const role_t *r = NULL;
  char path[600], file[160];
  return !resolve_payload("etahen", path, sizeof(path), file, sizeof(file), &r);
}

/* Payload Manager id to install from, or NULL when this firmware needs another build */
static const char*
setup_pmid(const setup_t *s) {
  if(!strcmp(s->role, "etahen") && fw_needs_community_etahen()) return NULL;
  return s->pmid;
}


static const setup_t*
setup_by_role(const char *role) {
  for(int i = 0; i < NSETUP; i++) if(!strcmp(g_setup[i].role, role)) return &g_setup[i];
  return NULL;
}


/* GET /boot/set?r=<role>&on=0|1 */
static void
boot_setup_set(const char *role, int on) {
  const setup_t *s = setup_by_role(role);
  const role_t *r = NULL;
  char path[600], file[160];
  pthread_t th;

  if(!s) return;
  if(!on) {
    if(boot_txt_disable(role)) logf_("setup: %s switched off in boot.txt", role);
    return;
  }
  if(!resolve_payload(role, path, sizeof(path), file, sizeof(file), &r)) {
    if(boot_txt_enable(role)) logf_("setup: %s switched on in boot.txt", role);
    if(!g_boot_running) {   /* load it now, the BootManager skips what runs */
      g_boot_running = 1;
      if(!pthread_create(&th, NULL, boot_thread, NULL)) pthread_detach(th);
      else g_boot_running = 0;
    }
    return;
  }
  if(!setup_pmid(s)) { logf_("setup: %s is not installed and not offered for firmware %s", role, fw_text()); return; }
  if(g_need_running) { logf_("setup: busy, try %s again in a moment", role); return; }
  g_need_running = 1;
  snprintf(g_need, sizeof(g_need), "%s>%s", setup_pmid(s), role);
  logf_("setup: installing %s through the Payload Manager", setup_pmid(s));
  if(pthread_create(&th, NULL, need_thread, NULL)) g_need_running = 0;
  else pthread_detach(th);
}


/* "Install basic set": install what is missing, switch all on, load them */
static void*
starter_thread(void *arg) {
  int ok = 0, bad = 0;
  (void)arg;
  logf_("setup: basic set started");
  for(int i = 0; i < NSTARTER; i++) {
    const setup_t *s = setup_by_role(g_starter[i]);
    const role_t *r = NULL;
    char path[600], file[160];
    if(!s) continue;
    if(!setup_pmid(s)) {   /* e.g. etaHEN on 11.00-13.60: only if the user brought the build */
      if(resolve_payload(s->role, path, sizeof(path), file, sizeof(file), &r)) {
        logf_("setup: %s skipped, firmware %s needs a build that is not in the Payload Manager", s->role, fw_text());
        continue;
      }
    } else if(pm_install_role(setup_pmid(s), s->role)) { bad++; continue; }
    if(boot_txt_enable(s->role)) logf_("setup: %s switched on in boot.txt", s->role);
    ok++;
  }
  logf_("setup: basic set: %d ready, %d failed", ok, bad);
  notify(TR("AutoInject: Grundausstattung %d bereit, %d Fehler", "AutoInject: basic set %d ready, %d failed"), ok, bad);
  if(ok) {
    for(int w = 0; w < 120 && g_boot_running; w++) sleep(1);   /* one run at a time */
    if(!g_boot_running) {
      pthread_t th;
      g_boot_running = 1;
      if(!pthread_create(&th, NULL, boot_thread, NULL)) pthread_detach(th);
      else g_boot_running = 0;
    }
  }
  g_starter_running = 0;
  g_need_running = 0;
  return NULL;
}


/* GET /boot/starter */
static void
boot_starter_start(void) {
  pthread_t th;
  if(g_starter_running || g_need_running) { logf_("setup: busy, try the basic set again in a moment"); return; }
  g_starter_running = g_need_running = 1;   /* need_thread and starter share the installer */
  g_need[0] = 0;                            /* no single row shows "installing" */
  if(pthread_create(&th, NULL, starter_thread, NULL)) g_starter_running = g_need_running = 0;
  else pthread_detach(th);
}


static void
render_boot_setup(FILE *f) {
  char *txt = read_file(BOOT_FILE, NULL);
  int any = 0, all = 1;

  for(int i = 0; i < NSETUP && txt; i++) any |= boot_txt_has(txt, g_setup[i].role);
  for(int i = 0; i < NSTARTER; i++) {
    const setup_t *s = setup_by_role(g_starter[i]);
    const role_t *r = NULL;
    char path[600], file[160];
    if(s && !setup_pmid(s) && resolve_payload(s->role, path, sizeof(path), file, sizeof(file), &r))
      continue;   /* not offered for this firmware and not brought: the button cannot help */
    all &= txt && boot_txt_has(txt, g_starter[i]);
  }
  fprintf(f, "<h2>%s</h2>", TR("Einrichtung", "Setup"));

  /* firmware line */
  unsigned fw = fw_code();
  fprintf(f, "<p class='sub'>%s <b>%s</b>", TR("Erkannte Firmware:", "Firmware detected:"), fw_text());
  if(fw > 0x1360)
    fputs(TR(" &middot; <span class='err'>f&uuml;r diese Firmware ist kein &ouml;ffentlicher Jailbreak bekannt, "
             "die Liste gilt f&uuml;r 7.00&ndash;13.60</span>",
             " &middot; <span class='err'>no public jailbreak is known for this firmware, the list is "
             "meant for 7.00&ndash;13.60</span>"), f);
  else if(fw_needs_community_etahen() && !etahen_installed())
    fputs(TR(" &middot; etaHEN aus dem Payload Manager (2.5B) ist hierf&uuml;r nicht best&auml;tigt, "
             "daf&uuml;r gibt es ein Community-Build (siehe Zeile etaHEN)",
             " &middot; the Payload Manager's etaHEN (2.5B) is not confirmed here, there is a community "
             "build instead (see the etaHEN row)"), f);
  fputs("</p>", f);

  if(g_starter_running)
    fputs(TR("<p class='hint'>Grundausstattung wird installiert &hellip; Seite in einer Minute aktualisieren.</p>",
             "<p class='hint'>Installing the basic set &hellip; refresh this page in a minute.</p>"), f);
  else if(!all)
    fprintf(f, "<p class='hint'>%s<br><a class='btn' style='margin:12px 0 0' href='/boot/starter'>%s</a></p>",
            TR("<b>Grundausstattung</b> wie in den Jailbreak-Anleitungen: ShadowMountPlus (Spiel-Abbilder), "
               "etaHEN (Homebrew-Basis), PKG-Manager und Web-Dateimanager. Fehlende werden &uuml;ber den "
               "Payload Manager installiert, eingeschaltet und gleich geladen.",
               "<b>Basic set</b> as in the jailbreak guides: ShadowMountPlus (game images), etaHEN (homebrew "
               "base), PKG-Manager and web file manager. Missing ones are installed through the Payload "
               "Manager, switched on and loaded right away."),
            TR("Grundausstattung installieren", "Install basic set"));
  if(!g_starter_running && !all && fw_needs_community_etahen() && !etahen_installed())
    fputs(TR("<p class='sub'>Auf deiner Firmware installiert der Knopf etaHEN nicht selbst: lade das Community-Build "
             "(Link in der Zeile etaHEN) in den Payload Manager, dann schaltet AutoInject es mit ein.</p>",
             "<p class='sub'>On your firmware the button does not install etaHEN itself: add the community "
             "build (link in the etaHEN row) to the Payload Manager, then AutoInject switches it on too.</p>"), f);
  if(!any)
    fputs(TR("<p class='hint'>Noch nichts ausgew&auml;hlt. Schalte unten ein, was beim Konsolenstart "
             "geladen werden soll. Fehlt ein Payload, installiert AutoInject ihn &uuml;ber den Payload Manager.</p>",
             "<p class='hint'>Nothing chosen yet. Switch on below what should load at console start. "
             "If a payload is missing, AutoInject installs it through the Payload Manager.</p>"), f);
  fprintf(f, "<table><tr><th>Payload</th><th>%s</th><th>%s</th><th></th></tr>",
          TR("Wof&uuml;r", "What for"), TR("Zustand", "State"));
  for(int i = 0; i < NSETUP; i++) {
    const setup_t *s = &g_setup[i];
    const role_t *r = NULL;
    char path[600], file[160];
    int inst = !resolve_payload(s->role, path, sizeof(path), file, sizeof(file), &r);
    int on = txt && boot_txt_has(txt, s->role);
    const char *gt = strchr(g_need, '>');
    int busy = g_need_running && gt && !strcmp(gt + 1, s->role);
    int runs = r && ((r->proc && proc_running(r->proc)) || (r->port && port_open(r->port)));

    fprintf(f, "<tr><td>%s</td><td>%s</td><td class='%s'>", s->role, TR(s->de, s->en),
            busy ? "" : on ? "ok" : inst ? "" : "dim");
    if(busy)       fputs(TR("wird installiert &hellip;", "installing &hellip;"), f);
    else if(on)    fputs(TR("AN", "ON"), f);
    else if(inst)  fputs(TR("installiert, aus", "installed, off"), f);
    else           fputs(TR("nicht installiert", "not installed"), f);
    if(runs) fputs(TR(" &middot; l&auml;uft", " &middot; running"), f);
    fputs("</td><td>", f);
    if(busy) ;
    else if(on)
      fprintf(f, "<a class='btn small grey' href='/boot/set?r=%s&on=0'>%s</a>", s->role, TR("Ausschalten", "Switch off"));
    else if(inst)
      fprintf(f, "<a class='btn small' href='/boot/set?r=%s&on=1'>%s</a>", s->role, TR("Einschalten", "Switch on"));
    else if(setup_pmid(s))
      fprintf(f, "<a class='btn small' href='/boot/set?r=%s&on=1'>%s</a>", s->role,
              TR("Installieren und einschalten", "Install and switch on"));
    else if(s->pmid)   /* offered, but not for this firmware */
      fprintf(f, "<span class='dim'>%s <a href='" ETAHEN_COMMUNITY_URL "' style='color:#4be3a2'>"
                 "GronedWaffel/etahen-11.00-13.60</a></span>",
              TR("Community-Build f&uuml;r deine Firmware:", "Community build for your firmware:"));
    else
      fputs(TR("<span class='dim'>nur als lokaler Payload</span>", "<span class='dim'>local payload only</span>"), f);
    fputs("</td></tr>", f);
  }
  fputs(TR("</table><p class='sub'>Ausschalten wirkt ab dem n&auml;chsten Konsolenstart.</p>",
           "</table><p class='sub'>Switching off takes effect at the next console start.</p>"), f);
  free(txt);
}