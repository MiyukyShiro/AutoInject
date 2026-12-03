/* SPDX-License-Identifier: GPL-3.0-or-later
   AutoInject - Copyright (C) 2026 the AutoInject authors. See LICENSE. */

/* json.c - tiny JSON parser for AutoInject (included from main.c).
   Taken from cheats.c on 2026-12-02 when the cheat pages were removed
   (cheats are CheatRunner's job); update.c reads the Payload Manager with it. */

enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

typedef struct jv {
  int type;
  int n, cap;
  char *s;            /* J_STR text, J_NUM source text */
  int b;              /* J_BOOL */
  char **keys;        /* J_OBJ */
  struct jv *kids;    /* J_ARR / J_OBJ */
} jv_t;


static void
jv_free(jv_t *v) {
  for(int i = 0; i < v->n; i++) {
    jv_free(&v->kids[i]);
    if(v->keys) free(v->keys[i]);
  }
  free(v->kids);
  free(v->keys);
  free(v->s);
  memset(v, 0, sizeof(*v));
}


static const char*
js_ws(const char *p) {
  while(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
  return p;
}


static int
hexv(int c) {
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}


static void
utf8_put(char *o, size_t *k, unsigned cp) {
  if(cp < 0x80) {
    o[(*k)++] = (char)cp;
  } else if(cp < 0x800) {
    o[(*k)++] = (char)(0xC0 | (cp >> 6));
    o[(*k)++] = (char)(0x80 | (cp & 63));
  } else if(cp < 0x10000) {
    o[(*k)++] = (char)(0xE0 | (cp >> 12));
    o[(*k)++] = (char)(0x80 | ((cp >> 6) & 63));
    o[(*k)++] = (char)(0x80 | (cp & 63));
  } else {
    o[(*k)++] = (char)(0xF0 | (cp >> 18));
    o[(*k)++] = (char)(0x80 | ((cp >> 12) & 63));
    o[(*k)++] = (char)(0x80 | ((cp >> 6) & 63));
    o[(*k)++] = (char)(0x80 | (cp & 63));
  }
}


/* 4 hex digits at p (bounded by end) or -1 */
static int
hex4(const char *p, const char *end) {
  int v = 0;
  if(end - p < 4) return -1;
  for(int i = 0; i < 4; i++) {
    int h = hexv(p[i]);
    if(h < 0) return -1;
    v = v * 16 + h;
  }
  return v;
}


/* p at the opening quote; returns the position after the closing quote */
static const char*
js_string(const char *p, char **out) {
  const char *q = ++p;
  while(*q && *q != '"') {
    if(*q == '\\' && q[1]) q++;
    q++;
  }
  if(*q != '"') return NULL;

  /* an escape never expands: \uXXXX (6) -> max 3 bytes, pair (12) -> 4 */
  char *o = malloc(q - p + 1);
  size_t k = 0;
  if(!o) return NULL;
  while(p < q) {
    if(*p != '\\') {
      o[k++] = *p++;
      continue;
    }
    p++;
    switch(*p) {
    case 'n': o[k++] = '\n'; p++; break;
    case 't': o[k++] = '\t'; p++; break;
    case 'r': o[k++] = '\r'; p++; break;
    case 'b': o[k++] = '\b'; p++; break;
    case 'f': o[k++] = '\f'; p++; break;
    case 'u': {
      int cp = hex4(p + 1, q);
      if(cp < 0) {
        o[k++] = '?';
        p++;
        break;
      }
      p += 5;
      if(cp >= 0xD800 && cp < 0xDC00 && q - p >= 6 && p[0] == '\\' && p[1] == 'u') {
        int lo = hex4(p + 2, q);
        if(lo >= 0xDC00 && lo < 0xE000) {
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          p += 6;
        }
      }
      utf8_put(o, &k, (unsigned)cp);
      break;
    }
    default:    /* \" \\ \/ */
      o[k++] = *p++;
    }
  }
  o[k] = 0;
  *out = o;
  return q + 1;
}


static const char*
js_value(const char *p, jv_t *v, int depth) {
  memset(v, 0, sizeof(*v));
  p = js_ws(p);
  if(depth > 64) return NULL;

  if(*p == '{' || *p == '[') {
    int obj = *p == '{';
    char close = obj ? '}' : ']';
    v->type = obj ? J_OBJ : J_ARR;
    p = js_ws(p + 1);
    if(*p == close) return p + 1;
    for(;;) {
      char *key = NULL;
      if(obj) {
        if(*p != '"' || !(p = js_string(p, &key))) return NULL;
        p = js_ws(p);
        if(*p != ':') {
          free(key);
          return NULL;
        }
        p++;
      }
      if(v->n == v->cap) {
        int nc = v->cap ? v->cap * 2 : 8;
        jv_t *nk = realloc(v->kids, nc * sizeof(jv_t));
        if(!nk) {
          free(key);
          return NULL;
        }
        memset(nk + v->cap, 0, (nc - v->cap) * sizeof(jv_t));
        v->kids = nk;
        if(obj) {
          char **nkeys = realloc(v->keys, nc * sizeof(char*));
          if(!nkeys) {
            free(key);
            return NULL;
          }
          memset(nkeys + v->cap, 0, (nc - v->cap) * sizeof(char*));
          v->keys = nkeys;
        }
        v->cap = nc;
      }
      jv_t *kid = &v->kids[v->n];
      if(obj) v->keys[v->n] = key;
      v->n++;
      if(!(p = js_value(p, kid, depth + 1))) return NULL;
      p = js_ws(p);
      if(*p == ',') {
        p = js_ws(p + 1);
        continue;
      }
      if(*p == close) return p + 1;
      return NULL;
    }
  }
  if(*p == '"') {
    v->type = J_STR;
    return js_string(p, &v->s);
  }
  if(*p == '-' || (*p >= '0' && *p <= '9')) {
    const char *s = p;
    while(*p && strchr("+-0123456789.eE", *p)) p++;
    v->type = J_NUM;
    v->s = strndup(s, p - s);
    return p;
  }
  if(!strncmp(p, "true", 4))  { v->type = J_BOOL; v->b = 1; return p + 4; }
  if(!strncmp(p, "false", 5)) { v->type = J_BOOL; v->b = 0; return p + 5; }
  if(!strncmp(p, "null", 4))  { v->type = J_NULL; return p + 4; }
  return NULL;
}


static jv_t*
jget(jv_t *o, const char *key) {
  if(!o || o->type != J_OBJ) return NULL;
  for(int i = 0; i < o->n; i++) {
    if(o->keys[i] && !strcmp(o->keys[i], key)) return &o->kids[i];
  }
  return NULL;
}


/* string or number value as text, else NULL */
static const char*
jstr(jv_t *o, const char *key) {
  jv_t *v = jget(o, key);
  if(v && (v->type == J_STR || v->type == J_NUM)) return v->s;
  return NULL;
}
