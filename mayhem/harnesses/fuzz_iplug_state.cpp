// IPlug plug-in state and preset loading (IPlug/IPlugPluginBase.cpp): the host state chunk
// (UnserializeState -> UnserializeParams and custom GetStr/Get data), the preset bank chunk
// (UnserializePresets), and VST2 .fxp/.fxb preset files (LoadPresetFromFXP / LoadBankFromFXB).
// The plug-in is upstream's headless test API class (Tests/Automated/IPlug/Harness/IPlugTestAPI.h)
// with a few parameters, presets and custom state, modelled on CustomStatePlug in TestPlugins.h.
// First input byte selects the entry point; the rest is the chunk / file contents.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include "IPlugTestAPI.h"
#include "common.h"

using namespace iplug;

namespace {
class FuzzStatePlug : public IPlugTestAPI
{
public:
  enum { kA = 0, kB, kC, kD, kNumParams };
  static constexpr int kTable = 4;

  static Config MakeConfig()
  {
    TestConfig c;
    c.nParams = kNumParams;
    c.nPresets = 3;
    c.chunks = true;
    return c.Make();
  }

  FuzzStatePlug() : IPlugTestAPI(InstanceInfo{}, MakeConfig())
  {
    GetParam(kA)->InitDouble("A", 1., 0., 10., 0.001);
    GetParam(kB)->InitInt("B", 3, 0, 10);
    GetParam(kC)->InitBool("C", false);
    GetParam(kD)->InitEnum("D", 0, {"one", "two", "three"});
    MakeDefaultPreset("Default", 3);
  }

  bool SerializeState(IByteChunk& chunk) const override
  {
    bool ok = SerializeParams(chunk);
    ok &= chunk.PutStr(mText.c_str()) > 0;
    ok &= chunk.Put(&mCounter) > 0;
    for (int i = 0; i < kTable; i++) ok &= chunk.Put(&mTable[i]) > 0;
    return ok;
  }

  int UnserializeState(const IByteChunk& chunk, int startPos) override
  {
    int pos = UnserializeParams(chunk, startPos);
    if (pos < 0) return pos;
    WDL_String text;
    pos = chunk.GetStr(text, pos);
    if (pos < 0) return pos;
    pos = chunk.Get(&mCounter, pos);
    for (int i = 0; i < kTable && pos >= 0; i++) pos = chunk.Get(&mTable[i], pos);
    if (pos >= 0) mText = text.Get();
    return pos;
  }

  std::string mText = "hello";
  int mCounter = 7;
  double mTable[kTable] = {1., 2., 3., 4.};
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1 || size > (1 << 20)) return -1;
  const uint8_t sel = data[0] % 4;
  data++; size--;

  FuzzStatePlug plug; // fresh plug-in per input: no state carries over
  IByteChunk chunk;
  if (size) chunk.PutBytes(data, (int)size);

  switch (sel)
  {
    case 0: plug.HostLoadState(chunk); break;
    case 1: plug.UnserializePresets(chunk, 0); break;
    case 2:
    case 3:
    {
      char *path = fuzz_write_tmp(data, size, sel == 2 ? ".fxp" : ".fxb");
      if (!path) return 0;
      if (sel == 2) plug.LoadPresetFromFXP(path);
      else plug.LoadBankFromFXB(path);
      unlink(path);
      free(path);
      break;
    }
  }

  IByteChunk out;
  plug.HostSaveState(out);
  IByteChunk presets;
  plug.SerializePresets(presets);
  return 0;
}
