// LICE LVG vector images (WDL/lice/lice_lvg.cpp): the project-state-style LVG text is parsed into
// a drawing list, then rendered with LICE's line/arc/circle/fill/blit primitives.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "heapbuf.h"
#include "projectcontext.h"
#include "lice/lice.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 18)) return -1;
  WDL_HeapBuf hb;
  if (size && !hb.Resize((int)size, false)) return 0;
  if (size) memcpy(hb.Get(), data, size);
  ProjectStateContext *ctx = ProjectCreateMemCtx_Read(&hb);
  if (!ctx) return 0;
  void *lvg = LICE_LoadLVGFromContext(ctx, NULL, 64, 64);
  delete ctx;
  if (lvg)
  {
    LICE_IBitmap *bm = LICE_RenderLVG(lvg, 48, 48, NULL);
    delete bm;
    LICE_DestroyLVG(lvg);
  }
  return 0;
}
