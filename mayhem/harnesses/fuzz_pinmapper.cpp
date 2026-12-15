// ChannelPinMapper::LoadState (WDL/audiobuffercontainer.cpp): plug-in pin-mapping state as stored
// in host project/preset state; then walk the mapping and re-serialize it.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "audiobuffercontainer.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  ChannelPinMapper m;
  if (!m.LoadState((const char *)data, (int)size)) return 0;
  const int npins = m.GetNPins(), nch = m.GetNChannels();
  volatile unsigned int sink = 0;
  for (int p = 0; p < npins && p < CHANNELPINMAPPER_MAXPINS; p++)
  {
    unsigned int ch = 0;
    while (m.m_mapping[p].enum_chans(&ch)) { sink += ch; ch++; }
    for (int c = 0; c < nch && c < 64; c++) sink += m.GetPin(p, c);
  }
  sink += m.IsStraightPassthrough();
  int len = 0;
  const char *st = m.SaveStateNew(&len);
  if (st && len > 0)
  {
    ChannelPinMapper m2;
    m2.LoadState(st, len);
  }
  (void)sink;
  return 0;
}
