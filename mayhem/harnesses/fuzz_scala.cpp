// ScalaScaleFile reader (WDL/scalafile.h): Scala .scl tuning files — comments, description, note
// count, cents and ratio pitches. The class only opens files, so the input goes via a temp file.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "scalafile.h"
#include "common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  char *path = fuzz_write_tmp(data, size, ".scl");
  if (!path) return 0;
  {
    ScalaScaleFile scl;
    if (scl.Open(path))
    {
      char descr[256];
      scl.ReadDescr(descr, sizeof(descr));
      const int n = scl.ReadNum();
      volatile double sink = 0;
      for (int i = 0; i < n && i < 4096; i++) sink += scl.ReadPitch();
      (void)sink;
    }
  }
  unlink(path);
  free(path);
  return 0;
}
