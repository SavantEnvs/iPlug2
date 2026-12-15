// REAPER-style project/state text reader (WDL/projectcontext.cpp + lineparse.h): line tokenizer,
// typed token getters, base64 binary blocks and text blocks, block skipping.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "wdlstring.h"
#include "heapbuf.h"
#include "lineparse.h"
#include "projectcontext.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  WDL_HeapBuf hb;
  if (size && !hb.Resize((int)size, false)) return 0;
  if (size) memcpy(hb.Get(), data, size);
  ProjectStateContext *ctx = ProjectCreateMemCtx_Read(&hb);
  if (!ctx) return 0;
  LineParser lp;
  volatile double sink = 0;
  for (int lines = 0; lines < 100000 && ProjectContext_GetNextLine(ctx, &lp); lines++)
  {
    const int n = lp.getnumtokens();
    for (int i = 0; i < n; i++)
    {
      sink += lp.gettoken_float(i);
      sink += lp.gettoken_int(i);
      sink += lp.gettoken_uint(i);
      sink += lp.gettoken_enum(i, "A\0B\0<\0>\0");
      const char *s = lp.gettoken_str(i);
      if (s) sink += strlen(s);
    }
    const char *t = n > 0 ? lp.gettoken_str(0) : "";
    if (!strcmp(t, "<BIN"))
    {
      WDL_HeapBuf out;
      sink += cfg_decode_binary(ctx, &out);
      sink += out.GetSize();
    }
    else if (!strcmp(t, "<TEXT"))
    {
      WDL_FastString out;
      sink += cfg_decode_textblock(ctx, &out);
      sink += out.GetLength();
    }
    else if (!strcmp(t, "<SKIP"))
    {
      sink += ProjectContext_EatCurrentBlock(ctx);
    }
  }
  (void)sink;
  delete ctx;
  return 0;
}
