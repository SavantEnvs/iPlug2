// LICE JPEG loader (WDL/lice/lice_jpg.cpp) over the vendored WDL/jpeglib decoder.
#include <stdint.h>
#include "lice/lice.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 22)) return -1;
  LICE_IBitmap *bm = LICE_LoadJPGFromMemory(data, (int)size);
  delete bm;
  return 0;
}
