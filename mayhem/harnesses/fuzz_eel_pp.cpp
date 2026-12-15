// EEL2 preprocessor (as WDL/eel2/eel_pp.cpp): <? ?> blocks are compiled and run by EEL2
// and their printf() output is spliced into the text.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdarg.h>
#include "../../WDL/wdlstring.h"
#include "../../WDL/ptrlist.h"
#include "../../WDL/eel2/eel_pproc.h"

void NSEEL_HOSTSTUB_EnterMutex() { }
void NSEEL_HOSTSTUB_LeaveMutex() { }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  WDL_FastString in, out;
  in.SetRaw((const char *)data, (int)size);
  EEL2_PreProcessor pproc; // fresh preprocessor (and EEL VM) per input
  const char *err = pproc.preprocess(in.Get(), &out);
  (void)err;
  return 0;
}
