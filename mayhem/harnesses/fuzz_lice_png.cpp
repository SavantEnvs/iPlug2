// LICE PNG loader (WDL/lice/lice_png.cpp) over the vendored WDL/libpng + WDL/zlib.
#include <stdint.h>
#include "lice/lice.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 22)) return -1;
  LICE_IBitmap *bm = LICE_LoadPNGFromMemory(data, (int)size);
  delete bm;
  return 0;
}
