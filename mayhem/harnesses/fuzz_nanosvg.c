// NanoSVG (Dependencies/IGraphics/NanoSVG, the SVG asset path behind IGraphics::LoadSVG):
// parse the input as SVG, then rasterize it into a small bitmap.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#define NANOSVG_IMPLEMENTATION
#include "nanosvg.h"
#define NANOSVGRAST_IMPLEMENTATION
#include "nanosvgrast.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  char *buf = (char *)malloc(size + 1); // nsvgParse needs a mutable NUL-terminated string
  if (!buf) return 0;
  memcpy(buf, data, size);
  buf[size] = 0;
  NSVGimage *img = nsvgParse(buf, "px", 96.0f);
  if (img)
  {
    NSVGrasterizer *r = nsvgCreateRasterizer();
    if (r)
    {
      enum { W = 64, H = 64 };
      static unsigned char pix[W * H * 4];
      float sc = 1.0f;
      if (img->width > 0 && img->height > 0)
      {
        float sx = W / img->width, sy = H / img->height;
        sc = sx < sy ? sx : sy;
        if (!(sc > 0.0f) || sc > 64.0f) sc = 1.0f;
      }
      nsvgRasterize(r, img, 0, 0, sc, pix, W, H, W * 4);
      nsvgDeleteRasterizer(r);
    }
    nsvgDelete(img);
  }
  free(buf);
  return 0;
}
