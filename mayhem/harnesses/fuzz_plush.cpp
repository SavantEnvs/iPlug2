// plush2 3D model readers (WDL/plush2/pl_read_*.cpp): the in-memory 3DS chunk reader and the ASCII
// .COB mesh reader (filename-only API, so it goes through a temp file).
// First input byte selects the reader; the rest is the model file.
//
// The .JAW reader is not fuzzed: it indexes vertices with unchecked sscanf results and normalises
// an empty vertex array through NULL, so practically every input crashes it on the first run and
// a fuzzer cannot get past it (Mayhem's sanity check fails). The 3DS reader trusts every chunk
// header (a 1-byte tail, hlen < 6, a child longer than its parent all overread), which crashes most
// mutations the same way; the harness checks the chunk framing first, as the reader's caller would
// have to, so the fuzzer explores the vertex/face/material/mapping readers inside the chunks.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "plush2/plush.h"
#include "common.h"

static uint32_t rd32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

// Mirrors _pl3DSChunkReader's walk: containers recurse, 0x4000 skips its NUL-terminated name.
static bool framing_ok(const uint8_t *p, size_t len, int depth)
{
  if (depth > 32) return false;
  while (len > 0)
  {
    if (len < 6) return false;
    const uint16_t id = p[0] | (p[1] << 8);
    const uint32_t hlen = rd32(p + 2);
    if (hlen < 6 || hlen > len) return false;
    const uint8_t *body = p + 6;
    size_t blen = hlen - 6;
    switch (id)
    {
      case 0x4D4D: case 0x3D3D: case 0xAFFF: case 0xA010: case 0xA020: case 0xA030: case 0xA200:
      case 0x4100:
        if (!framing_ok(body, blen, depth + 1)) return false;
        break;
      case 0x4000:
      {
        const uint8_t *z = (const uint8_t *)memchr(body, 0, blen);
        if (!z) return false;
        size_t n = (size_t)(z - body) + 1;
        if (!framing_ok(body + n, blen - n, depth + 1)) return false;
        break;
      }
      default: break;
    }
    p += hlen; len -= hlen;
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1 || size > (1 << 20)) return -1;
  const uint8_t sel = data[0] & 1;
  data++; size--;
  pl_Mat mat;
  pl_Obj *obj = NULL;
  if (sel == 0)
  {
    if (!size || !framing_ok(data, size, 0)) return -1;
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf) return 0;
    memcpy(buf, data, size);
    obj = plRead3DSObj(buf, (int)size, &mat);
    delete obj;
    free(buf);
    return 0;
  }
  char *path = fuzz_write_tmp(data, size, ".cob");
  if (!path) return 0;
  obj = plReadCOBObj(path, &mat);
  delete obj;
  unlink(path);
  free(path);
  return 0;
}
