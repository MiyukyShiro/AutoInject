/* SPDX-License-Identifier: GPL-3.0-or-later
   AutoInject - Copyright (C) 2026 the AutoInject authors. See LICENSE. */

/* update.c - Auto-Update for the payloads of Payload Manager
 * (included from main.c after cheats.c, uses its JSON parser).
 *
 * After the BootManager has loaded everything (and on demand from /boot):
 *  1. Payload Manager refreshes its repositories   POST /repository_refresh
 *  2. installed payloads                            GET  /list_payloads
 *  3. what the repositories offer                   GET  /repository_payloads
 *  4. a repository payload whose version number is HIGHER than the installed
 *     one is installed again from the same source  POST /repository_install
 *     (Payload Manager downloads and checks the checksum), then the old file
 *     of that slot is removed so only the newest version stays.
 *
 * Never touched: local payloads (etaHEN, kstuff, Leonida, AutoInject ...,
 * the repository has other builds of those) and the ids in "ausnahmen".
 * Running payloads are not restarted: the new version runs from the next start.
 *
 * Settings: ROOT/update.txt   auto=an|aus   ausnahmen=elfldr,...
 */

#define UPDATE_CFG  ROOT "/update.txt"
#define UPD_MAX     64

typedef struct {
  char id[64], name[64], have[48], want[48], status[96];
} upd_t;

static upd_t g_upd[UPD_MAX];
static int   g_nupd = 0;
static int   g_upd_running = 0;
static int   auto_update_manual = 0;   /* started with the button: install even if auto=aus */
static char  g_upd_summary[200] = "";   /* "" = not checked yet */
static char  g_upd_when[32] = "";
#define UPD_LAST ROOT "/.update_last"   /* "when\tsummary" of the last check, survives restarts */


static void
upd_last_load(void) {
  char *t = read_file(UPD_LAST, NULL);
  if(!t) return;
  char *tab = strchr(t, '\t');
  if(tab) {
    *tab = 0;
    trim(tab + 1);
    snprintf(g_upd_when, sizeof(g_upd_when), "%s", t);
    snprintf(g_upd_summary, sizeof(g_upd_summary), "%s", tab + 1);
  }
  free(t);
}


/* ---------- settings ---------- */

static void
upd_settings(int *on, char *except, size_t n) {
  size_t len = 0;
  char *t = read_file(UPDATE_CFG, &len);

  *on = 1;
  snprintf(except, n, ",elfldr,");
  if(!t) {
    write_file(UPDATE_CFG,
               "# Auto-Update der Payloads aus dem Payload Manager\n"
               "# auto=an  -> nach jedem Konsolenstart nach neueren Versionen suchen\n"
               "# auto=aus -> nur per Knopf auf der BootManager-Seite\n"
               "auto=an\n"
               "# diese Payloads nie automatisch aktualisieren (IDs, mit Komma getrennt)\n"
               "ausnahmen=elfldr\n");
    return;
  }
  for(char *line = strtok(t, "\n"); line; line = strtok(NULL, "\n")) {
    while(*line == ' ' || *line == '\t') line++;
    if(*line == '#') continue;
    if(!strncasecmp(line, "auto=", 5)) *on = strncasecmp(line + 5, "aus", 3) != 0;
    if(!strncasecmp(line, "ausnahmen=", 10)) {
      snprintf(except, n, ",%s,", line + 10);
      for(char *p = except; *p; p++) if(*p == ' ' || *p == '\r') *p = ',';
    }
  }
  free(t);
}


/* ---------- Payload Manager with large answers ---------- */

/* body as malloc'd text, NULL on failure; *code gets the HTTP status */
static char*
pm_fetch(const char *method, const char *path, int *code) {
  struct sockaddr_in sa;
  struct timeval tv = {120, 0};   /* repository refresh / install can take a while */
  char req[1200];
  size_t got = 0, cap = 1 << 16;
  int fd;

  *code = 0;
  if((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) return NULL;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(PM_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(connect(fd, (struct sockaddr*)&sa, sizeof(sa))) {
    close(fd);
    return NULL;
  }
  int n = snprintf(req, sizeof(req),
                   "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-PLDMGR-Request: 1\r\n"
                   "Content-Length: 0\r\nConnection: close\r\n\r\n", method, path);
  write(fd, req, n);

  char *buf = malloc(cap + 1);
  while(buf) {
    if(got == cap) {
      if(cap >= (8u << 20)) break;
      char *nb = realloc(buf, cap * 2 + 1);
      if(!nb) break;
      buf = nb;
      cap *= 2;
    }
    ssize_t r = read(fd, buf + got, cap - got);
    if(r <= 0) break;
    got += r;
  }
  close(fd);
  if(!buf) return NULL;
  buf[got] = 0;

  if(!strncmp(buf, "HTTP/", 5)) {
    char *sp = strchr(buf, ' ');
    if(sp) *code = atoi(sp + 1);
  }
  char *body = strstr(buf, "\r\n\r\n");
  char *out = strdup(body ? body + 4 : "");
  free(buf);
  return out;
}


static const char*
ujs(jv_t *o, const char *key) {   /* like jstr, but "" instead of NULL */
  const char *s = jstr(o, key);
  return s ? s : "";
}


static void
url_enc(const char *s, char *out, size_t n) {
  static const char hex[] = "0123456789ABCDEF";
  size_t k = 0;
  for(; *s && k + 4 < n; s++) {
    unsigned char c = *s;
    if((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
       c == '-' || c == '_' || c == '.' || c == '~') {
      out[k++] = c;
    } else {
      out[k++] = '%';
      out[k++] = hex[c >> 4];
      out[k++] = hex[c & 15];
    }
  }
  out[k] = 0;
}


/* compares the numbers in two version strings: "v13.0.19" vs "13.0.16",
   "1.7beta12" -> 1,7,12. >0 if a is newer. Without numbers: 0. */
static int
ver_cmp(const char *a, const char *b) {
  for(;;) {
    while(*a && (*a < '0' || *a > '9')) a++;
    while(*b && (*b < '0' || *b > '9')) b++;
    if(!*a && !*b) return 0;
    if(!*a) return -1;
    if(!*b) return 1;
    unsigned long long x = strtoull(a, (char**)&a, 10);
    unsigned long long y = strtoull(b, (char**)&b, 10);
    if(x != y) return x > y ? 1 : -1;
  }
}


/* after an install: remove the other payload files of that slot folder */
static void
upd_prune(const char *path_new) {
  char dir[600];
  const char *slash = strrchr(path_new, '/');
  if(!slash || strncmp(path_new, PLD_ROOT "/repo/", strlen(PLD_ROOT "/repo/"))) return;
  snprintf(dir, sizeof(dir), "%.*s", (int)(slash - path_new), path_new);
  DIR *d = opendir(dir);
  struct dirent *de;
  if(!d) return;
  while((de = readdir(d))) {
    char full[900];
    if(!is_payload(de->d_name) || !strcmp(de->d_name, slash + 1)) continue;
    snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
    if(!unlink(full)) logf_("Auto-Update: old file %s removed", full);
  }
  closedir(d);
}


/* ---------- the check ---------- */

static void
auto_update(void) {
  int on, code, updated = 0, failed = 0, newer_here = 0;
  char except[300];
  jv_t inst, repo;

  if(g_upd_running) return;
  g_upd_running = 1;
  upd_settings(&on, except, sizeof(except));
  g_nupd = 0;
  snprintf(g_upd_summary, sizeof(g_upd_summary), "%s", TR("pr\xC3\xBC" "fe...", "checking..."));
  {
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(g_upd_when, sizeof(g_upd_when), "%d.%m. %H:%M", &tm);
  }

  free(pm_fetch("POST", "/repository_refresh", &code));
  logf_("Auto-Update: repository refresh -> HTTP %d", code);

  char *ti = pm_fetch("GET", "/list_payloads", &code);
  char *tr = pm_fetch("GET", "/repository_payloads", &code);
  if(!ti || !tr || !js_value(ti, &inst, 0) || !js_value(tr, &repo, 0)) {
    snprintf(g_upd_summary, sizeof(g_upd_summary), "%s", TR("Payload Manager antwortet nicht", "Payload Manager does not answer"));
    logf_("Auto-Update: Payload Manager did not answer");
    free(ti);
    free(tr);
    g_upd_running = 0;
    return;
  }

  jv_t *items = jget(&inst, "items"), *srcs = jget(&repo, "sources");
  for(int i = 0; items && items->type == J_ARR && i < items->n && g_nupd < UPD_MAX; i++) {
    jv_t *it = &items->kids[i];
    if(strcmp(ujs(it, "kind"), "repo")) continue;
    const char *id = ujs(it, "id"), *surl = ujs(it, "source_url");

    /* the same payload in the same repository */
    jv_t *offer = NULL;
    for(int s = 0; srcs && srcs->type == J_ARR && s < srcs->n && !offer; s++) {
      if(strcmp(ujs(&srcs->kids[s], "url"), surl)) continue;
      jv_t *pl = jget(&srcs->kids[s], "payloads");
      for(int k = 0; pl && pl->type == J_ARR && k < pl->n; k++)
        if(!strcmp(ujs(&pl->kids[k], "id"), id)) { offer = &pl->kids[k]; break; }
    }
    if(!offer) continue;

    const char *have = ujs(it, "version"), *want = ujs(offer, "version");
    int cmp = ver_cmp(want, have);
    if(cmp < 0) newer_here++;
    if(cmp <= 0) continue;   /* same or older in the repository: nothing to do */

    upd_t *u = &g_upd[g_nupd++];
    snprintf(u->id, sizeof(u->id), "%s", id);
    snprintf(u->name, sizeof(u->name), "%s", ujs(it, "name")[0] ? ujs(it, "name") : id);
    snprintf(u->have, sizeof(u->have), "%s", have);
    snprintf(u->want, sizeof(u->want), "%s", want);

    char key[80];
    snprintf(key, sizeof(key), ",%s,", id);
    if(strstr(except, key)) {
      snprintf(u->status, sizeof(u->status), "%s", TR("Ausnahme (update.txt), nicht installiert", "exception (update.txt), not installed"));
      continue;
    }
    if(!on && !auto_update_manual) {
      snprintf(u->status, sizeof(u->status), "%s", TR("verf\xC3\xBC" "gbar (Auto-Update aus)", "available (auto-update off)"));
      continue;
    }

    char eid[160], esrc[700], path[1000];
    url_enc(id, eid, sizeof(eid));
    url_enc(surl, esrc, sizeof(esrc));
    snprintf(path, sizeof(path), "/repository_install?id=%s&source_url=%s", eid, esrc);
    snprintf(u->status, sizeof(u->status), "%s", TR("wird installiert...", "installing..."));
    char *r = pm_fetch("POST", path, &code);
    logf_("Auto-Update: %s %s -> %s: HTTP %d %.150s", id, have, want, code, r ? r : "");
    free(r);
    if(code != 200) {
      snprintf(u->status, sizeof(u->status), TR("FEHLER (Payload Manager HTTP %d)", "ERROR (Payload Manager HTTP %d)"), code);
      failed++;
      continue;
    }

    /* confirm: the slot now holds the new version */
    char *t2 = pm_fetch("GET", "/list_payloads", &code);
    jv_t inst2;
    int done = 0;
    if(t2 && js_value(t2, &inst2, 0)) {
      jv_t *it2 = jget(&inst2, "items");
      for(int k = 0; it2 && it2->type == J_ARR && k < it2->n; k++) {
        jv_t *x = &it2->kids[k];
        if(strcmp(ujs(x, "id"), id) || strcmp(ujs(x, "source_url"), surl)) continue;
        if(!ver_cmp(ujs(x, "version"), want)) {
          upd_prune(ujs(x, "path"));
          done = 1;
        }
      }
      jv_free(&inst2);
    }
    free(t2);
    if(done) {
      snprintf(u->status, sizeof(u->status), "%s", TR("aktualisiert, aktiv nach dem n\xC3\xA4" "chsten Start", "updated, active after the next start"));
      updated++;
    } else {
      snprintf(u->status, sizeof(u->status), "%s", TR("FEHLER: neue Version nicht im Payload Manager", "ERROR: new version not in the Payload Manager"));
      failed++;
    }
  }
  jv_free(&inst);
  jv_free(&repo);
  free(ti);
  free(tr);

  if(updated || failed)
    snprintf(g_upd_summary, sizeof(g_upd_summary), TR("%d aktualisiert, %d Fehler", "%d updated, %d errors"), updated, failed);
  else if(g_nupd)
    snprintf(g_upd_summary, sizeof(g_upd_summary), TR("%d Update(s) verf\xC3\xBC" "gbar", "%d update(s) available"), g_nupd);
  else
    snprintf(g_upd_summary, sizeof(g_upd_summary), "%s", TR("alles aktuell", "all up to date"));
  logf_("Auto-Update: %s (%d installed newer than the repository)", g_upd_summary, newer_here);
  {
    char last[260];
    snprintf(last, sizeof(last), "%s\t%s\n", g_upd_when, g_upd_summary);
    write_file(UPD_LAST, last);
  }

  if(updated) {
    char names[160] = "";
    for(int i = 0; i < g_nupd; i++)
      if((!strncmp(g_upd[i].status, "aktualisiert", 12) || !strncmp(g_upd[i].status, "updated", 7)) &&
         strlen(names) < 120) {
        strcat(names, names[0] ? ", " : "");
        strcat(names, g_upd[i].id);
      }
    notify(TR("Auto-Update: %d Payload(s) aktualisiert\n%s\naktiv nach dem n\xC3\xA4" "chsten Start",
              "Auto-update: %d payload(s) updated\n%s\nactive after the next start"), updated, names);
  }
  if(failed) notify(TR("Auto-Update: %d Fehler (siehe BootManager-Seite)",
                       "Auto-update: %d errors (see the BootManager page)"), failed);
  g_upd_running = 0;
}


static void*
update_thread(void *arg) {
  int manual = arg != NULL, on;
  char except[300];

  upd_settings(&on, except, sizeof(except));
  if(!manual && !on) {
    snprintf(g_upd_summary, sizeof(g_upd_summary), "%s", TR("Auto-Update aus (update.txt)", "auto-update off (update.txt)"));
    return NULL;
  }
  if(!manual) sleep(30);   /* let the console settle after the boot */
  auto_update_manual = manual;
  auto_update();
  return NULL;
}


/* section on the BootManager page */
static void
render_updates(FILE *f) {
  int on;
  char except[300];
  upd_settings(&on, except, sizeof(except));
  if(!g_upd_when[0] && !g_upd_running) upd_last_load();

  fputs("<h2>Auto-Update</h2><div class='sub'>", f);
  fprintf(f, TR("Automatisch nach jedem Konsolenstart: <b>%s</b> &middot; Ausnahmen: ",
                "Automatically after every console start: <b>%s</b> &middot; exceptions: "),
          on ? TR("an", "on") : TR("aus", "off"));
  html_esc(f, except);
  fputs(TR(" &middot; Einstellungen in " UPDATE_CFG "<br>Nur Payloads aus dem Repository, nur h&ouml;here "
           "Versionen. Lokale Payloads (etaHEN, kstuff, Leonida, AutoInject ...) bleiben, wie sie sind.<br>"
           "Letzte Pr&uuml;fung: ",
           " &middot; settings in " UPDATE_CFG "<br>Only payloads from the repository, only higher "
           "versions. Local payloads (etaHEN, kstuff, Leonida, AutoInject ...) stay as they are.<br>"
           "Last check: "), f);
  html_esc(f, g_upd_when[0] ? g_upd_when : "-");
  fputs(" &middot; ", f);
  int nu, nf;
  if(!g_upd_summary[0])
    fputs(TR("noch nicht gepr&uuml;ft", "not checked yet"), f);
  else if(sscanf(g_upd_summary, "%d %*s %d", &nu, &nf) == 2)
    fprintf(f, TR("%d aktualisiert, %d Fehler", "%d updated, %d errors"), nu, nf);
  else if(sscanf(g_upd_summary, "%d", &nu) == 1)
    fprintf(f, TR("%d Update(s) verf&uuml;gbar", "%d update(s) available"), nu);
  else
    html_tr(f, g_upd_summary);
  fprintf(f, "</div><a class='btn' href='/update/run'>%s</a>",
          TR("Jetzt nach Updates suchen", "Check for updates now"));
  if(g_nupd) {
    fprintf(f, "<table><tr><th>Payload</th><th>%s</th><th>%s</th><th>Status</th></tr>",
            TR("installiert", "installed"), TR("neu", "new"));
    for(int i = 0; i < g_nupd; i++) {
      fputs("<tr><td>", f);
      html_esc(f, g_upd[i].name);
      fputs("</td><td class='mono'>", f);
      html_esc(f, g_upd[i].have);
      fputs("</td><td class='mono'>", f);
      html_esc(f, g_upd[i].want);
      fputs("</td><td>", f);
      html_tr(f, g_upd[i].status);
      fputs("</td></tr>", f);
    }
    fputs("</table>", f);
  }
}
