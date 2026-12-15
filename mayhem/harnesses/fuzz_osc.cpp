// OSC packet parsing (IPlug/Extras/OSC/IPlugOSC_msg.cpp) as received over UDP by IPlugOSC.
// DebugDump() is left out: nothing in IPlug calls it on received packets.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "IPlugOSC_msg.h"
using namespace iplug;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > 65536) return -1; // a UDP datagram
  char *buf = (char *)malloc(size + 1);
  if (!buf) return 0;
  if (size) memcpy(buf, data, size);
  buf[size] = 0;
  {
    OscMessageRead msg(buf, (int)size);
    volatile size_t sink = 0;
    const char *m = msg.GetMessage();
    if (m) sink += strlen(m);
    const int nargs = msg.GetNumArgs();
    for (int i = 0; i < nargs && i < 1024; i++)
    {
      char t = 0;
      sink += msg.GetIndexedArg(i, &t) != NULL;
    }
    while (const char *w = msg.PopWord()) sink += strlen(w);
    for (int i = 0; i < nargs + 1 && i < 1024; i++)
    {
      if (const int *v = msg.PopIntArg(true)) { sink += *v; msg.PopIntArg(false); continue; }
      if (const float *f = msg.PopFloatArg(true)) { sink += (size_t)(*f != 0.0f); msg.PopFloatArg(false); continue; }
      if (const char *s = msg.PopStringArg(false)) { sink += strlen(s); continue; }
      break;
    }
    (void)sink;
  }
  free(buf);
  return 0;
}
