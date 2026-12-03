/* SPDX-License-Identifier: GPL-3.0-or-later
   AutoInject - Copyright (C) 2026 the AutoInject authors. See LICENSE. */

/* unpack.c - SHA-256, inflate (RFC 1951) and reading one file out of a zip.
   Small and self-contained: the PS5 payload SDK has no zlib and no libmd.
   Included from main.c; also compiled on the PC by test/unpack_test.sh. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>


/* ---------- SHA-256 (FIPS 180-4) ---------- */

typedef struct {
  uint32_t h[8];
  uint64_t len;
  uint8_t buf[64];
  size_t n;
} sha256_t;

static const uint32_t SHA_K[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void
sha256_block(sha256_t *s, const uint8_t *p) {
  uint32_t w[64], a, b, c, d, e, f, g, h;
  for(int i = 0; i < 16; i++)
    w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
  for(int i = 16; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
  e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
  for(int i = 0; i < 64; i++) {
    uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i];
    uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
  s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

/* SHA-256 of data as 64 lowercase hex digits */
static void
sha256_hex(const void *data, size_t len, char out[65]) {
  static const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  sha256_t s;
  const uint8_t *p = data;
  memcpy(s.h, H0, sizeof(H0));
  s.len = len;
  s.n = 0;
  while(len >= 64) { sha256_block(&s, p); p += 64; len -= 64; }
  memcpy(s.buf, p, len);
  s.buf[len] = 0x80;
  memset(s.buf + len + 1, 0, 63 - len);
  if(len >= 56) { sha256_block(&s, s.buf); memset(s.buf, 0, 64); }
  uint64_t bits = s.len * 8;
  for(int i = 0; i < 8; i++) s.buf[63 - i] = (uint8_t)(bits >> (i * 8));
  sha256_block(&s, s.buf);
  for(int i = 0; i < 32; i++) {
    static const char hx[] = "0123456789abcdef";
    uint8_t v = (uint8_t)(s.h[i / 4] >> (24 - (i % 4) * 8));
    out[i * 2] = hx[v >> 4];
    out[i * 2 + 1] = hx[v & 15];
  }
  out[64] = 0;
}


/* ---------- inflate ---------- */

typedef struct {
  const uint8_t *in;
  size_t inlen, pos;
  uint32_t bitbuf;
  int bitcnt;
  uint8_t *out;
  size_t outlen, outpos;
  int err;
} inf_t;

typedef struct {
  uint16_t count[16];   /* codes per length */
  uint16_t symbol[320]; /* symbols ordered by code */
} huff_t;

static int
inf_bits(inf_t *s, int need) {
  uint32_t v = s->bitbuf;
  while(s->bitcnt < need) {
    if(s->pos >= s->inlen) { s->err = 1; return 0; }
    v |= (uint32_t)s->in[s->pos++] << s->bitcnt;
    s->bitcnt += 8;
  }
  s->bitbuf = v >> need;
  s->bitcnt -= need;
  return (int)(v & ((1u << need) - 1));
}

static int
huff_build(huff_t *h, const uint8_t *len, int n) {
  uint16_t offs[16];
  int left = 1;
  memset(h->count, 0, sizeof(h->count));
  for(int i = 0; i < n; i++) h->count[len[i]]++;
  if(h->count[0] == n) return 0;
  for(int l = 1; l < 16; l++) {
    left <<= 1;
    left -= h->count[l];
    if(left < 0) return -1;   /* over-subscribed */
  }
  offs[1] = 0;
  for(int l = 1; l < 15; l++) offs[l + 1] = offs[l] + h->count[l];
  for(int i = 0; i < n; i++)
    if(len[i]) h->symbol[offs[len[i]]++] = (uint16_t)i;
  return left;
}

static int
huff_decode(inf_t *s, const huff_t *h) {
  int code = 0, first = 0, index = 0;
  for(int l = 1; l < 16; l++) {
    code |= inf_bits(s, 1);
    if(s->err) return -1;
    int count = h->count[l];
    if(code - count < first) return h->symbol[index + (code - first)];
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  s->err = 1;
  return -1;
}

static const uint16_t LEN_BASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                      35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                      3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DIST_BASE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                       257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                       8193, 12289, 16385, 24577};
static const uint8_t DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                       7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

static int
inf_codes(inf_t *s, const huff_t *lit, const huff_t *dist) {
  for(;;) {
    int sym = huff_decode(s, lit);
    if(sym < 0) return -1;
    if(sym < 256) {
      if(s->outpos >= s->outlen) return -1;
      s->out[s->outpos++] = (uint8_t)sym;
    } else if(sym == 256) {
      return 0;
    } else {
      sym -= 257;
      if(sym >= 29) return -1;
      size_t len = LEN_BASE[sym] + inf_bits(s, LEN_EXTRA[sym]);
      int ds = huff_decode(s, dist);
      if(ds < 0 || ds >= 30) return -1;
      size_t d = DIST_BASE[ds] + inf_bits(s, DIST_EXTRA[ds]);
      if(s->err || d > s->outpos || s->outpos + len > s->outlen) return -1;
      for(size_t i = 0; i < len; i++, s->outpos++) s->out[s->outpos] = s->out[s->outpos - d];
    }
  }
}

/* raw deflate data -> out (exactly outlen bytes expected); 0 = ok */
static int
inflate_raw(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
  inf_t s = {in, inlen, 0, 0, 0, out, outlen, 0, 0};
  static const uint8_t ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
  huff_t lit, dist;
  int last;
  do {
    last = inf_bits(&s, 1);
    int type = inf_bits(&s, 2);
    if(s.err) return -1;
    if(type == 0) {                       /* stored */
      s.bitbuf = 0;
      s.bitcnt = 0;
      if(s.pos + 4 > s.inlen) return -1;
      unsigned len = s.in[s.pos] | s.in[s.pos + 1] << 8;
      unsigned nlen = s.in[s.pos + 2] | s.in[s.pos + 3] << 8;
      s.pos += 4;
      if((len ^ 0xffff) != nlen || s.pos + len > s.inlen || s.outpos + len > s.outlen) return -1;
      memcpy(s.out + s.outpos, s.in + s.pos, len);
      s.pos += len;
      s.outpos += len;
    } else if(type == 1) {                /* fixed codes */
      uint8_t l[288];
      int i = 0;
      for(; i < 144; i++) l[i] = 8;
      for(; i < 256; i++) l[i] = 9;
      for(; i < 280; i++) l[i] = 7;
      for(; i < 288; i++) l[i] = 8;
      huff_build(&lit, l, 288);
      for(i = 0; i < 30; i++) l[i] = 5;
      huff_build(&dist, l, 30);
      if(inf_codes(&s, &lit, &dist)) return -1;
    } else if(type == 2) {                /* dynamic codes */
      uint8_t l[320];
      huff_t lencode;
      int nlen = inf_bits(&s, 5) + 257, ndist = inf_bits(&s, 5) + 1, ncode = inf_bits(&s, 4) + 4;
      if(s.err || nlen > 286 || ndist > 30) return -1;
      memset(l, 0, 19);
      for(int i = 0; i < ncode; i++) l[ORDER[i]] = (uint8_t)inf_bits(&s, 3);
      if(s.err || huff_build(&lencode, l, 19) != 0) return -1;
      for(int i = 0; i < nlen + ndist;) {
        int sym = huff_decode(&s, &lencode);
        if(sym < 0) return -1;
        if(sym < 16) { l[i++] = (uint8_t)sym; continue; }
        int rep, val = 0;
        if(sym == 16) {
          if(!i) return -1;
          val = l[i - 1];
          rep = 3 + inf_bits(&s, 2);
        } else if(sym == 17) {
          rep = 3 + inf_bits(&s, 3);
        } else {
          rep = 11 + inf_bits(&s, 7);
        }
        if(s.err || i + rep > nlen + ndist) return -1;
        while(rep--) l[i++] = (uint8_t)val;
      }
      if(!l[256]) return -1;
      int e1 = huff_build(&lit, l, nlen);
      if(e1 < 0 || (e1 > 0 && nlen - lit.count[0] != 1)) return -1;
      int e2 = huff_build(&dist, l + nlen, ndist);
      if(e2 < 0 || (e2 > 0 && ndist - dist.count[0] != 1)) return -1;
      if(inf_codes(&s, &lit, &dist)) return -1;
    } else {
      return -1;
    }
  } while(!last);
  return s.outpos == s.outlen ? 0 : -1;
}


/* ---------- zip ---------- */

#include <fnmatch.h>
static char g_zip_hit[256];   /* name of the entry zip_extract found */

static uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

/* the file `name` from the zip in buf -> malloc'd *out / *outlen; 0 = ok */
static int
zip_extract(const uint8_t *buf, size_t len, const char *name, uint8_t **out, size_t *outlen) {
  size_t nl = strlen(name);
  if(len < 22) return -1;
  /* end of central directory: last 22..65557 bytes */
  size_t eocd = len - 22;
  while(rd32(buf + eocd) != 0x06054b50) {
    if(eocd == 0 || len - eocd > 22 + 65535) return -1;
    eocd--;
  }
  size_t cd = rd32(buf + eocd + 16), entries = rd16(buf + eocd + 10);
  for(size_t i = 0; i < entries; i++) {
    if(cd + 46 > len || rd32(buf + cd) != 0x02014b50) return -1;
    int method = rd16(buf + cd + 10);
    size_t csize = rd32(buf + cd + 20), usize = rd32(buf + cd + 24);
    size_t fnl = rd16(buf + cd + 28), xl = rd16(buf + cd + 30), cl = rd16(buf + cd + 32);
    size_t loc = rd32(buf + cd + 42);
    if(cd + 46 + fnl > len) return -1;
    int hit = 0;
    if(strchr(name, '*')) {   /* a pattern (fnmatch), e.g. any folder + LeonidaLoader*.elf */
      char en[256];
      if(fnl && fnl < sizeof(en)) {
        memcpy(en, buf + cd + 46, fnl);
        en[fnl] = 0;
        hit = en[fnl - 1] != '/' && !fnmatch(name, en, 0);
      }
    } else {
      hit = fnl == nl && !memcmp(buf + cd + 46, name, nl);
    }
    if(hit) {
      snprintf(g_zip_hit, sizeof(g_zip_hit), "%.*s", (int)fnl, (const char*)buf + cd + 46);
      if(loc + 30 > len || rd32(buf + loc) != 0x04034b50) return -1;
      size_t data = loc + 30 + rd16(buf + loc + 26) + rd16(buf + loc + 28);
      if(data + csize > len || usize > 256u * 1024 * 1024) return -1;
      uint8_t *o = malloc(usize ? usize : 1);
      if(!o) return -1;
      int rc = method == 0 ? (csize == usize ? (memcpy(o, buf + data, usize), 0) : -1)
             : method == 8 ? inflate_raw(buf + data, csize, o, usize) : -1;
      if(rc) { free(o); return -1; }
      *out = o;
      *outlen = usize;
      return 0;
    }
    cd += 46 + fnl + xl + cl;
  }
  return -1;
}
