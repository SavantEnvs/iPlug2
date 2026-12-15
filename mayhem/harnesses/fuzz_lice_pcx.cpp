// LICE PCX loader (WDL/lice/lice_pcx.cpp): RLE decoder + palette.
// LICE_LoadPCX only takes a filename, so the input goes through a temp file.
#include <stdint.h>
#include "lice/lice.h"
#include "common.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 22)) return -1;
  char *path = fuzz_write_tmp(data, size, ".pcx");
  if (!path) return 0;
  LICE_IBitmap *bm = LICE_LoadPCX(path, NULL);
  delete bm;
  unlink(path);
  free(path);
  return 0;
}
