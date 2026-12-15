// LICE GIF loader (WDL/lice/lice_gif.cpp, all frames) over the vendored WDL/giflib.
// LICE_LoadGIF only takes a filename, so the input goes through a temp file.
#include <stdint.h>
#include "lice/lice.h"
#include "common.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 22)) return -1;
  char *path = fuzz_write_tmp(data, size, ".gif");
  if (!path) return 0;
  int nframes = 0;
  LICE_IBitmap *bm = LICE_LoadGIF(path, NULL, &nframes);
  delete bm;
  unlink(path);
  free(path);
  return 0;
}
