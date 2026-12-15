// EEL2 lexer/parser/compiler/evaluator: compile the input as a script, run it if it compiled.
// Built with EEL_TARGET_PORTABLE and a bounded NSEEL_LOOPFUNC_SUPPORT_MAXLEN so loops terminate.
// Only the core NSEEL builtins are available (no file/net/gfx functions are registered).
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ns-eel.h"

void NSEEL_HOSTSTUB_EnterMutex(void) { }
void NSEEL_HOSTSTUB_LeaveMutex(void) { }

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc; (void)argv;
  NSEEL_init();
  NSEEL_RAM_limitmem = 64u << 20; // set once; bounds script-allocated RAM
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char *code = (char *)malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = 0;

  NSEEL_VMCTX vm = NSEEL_VM_alloc(); // fresh VM (vars + RAM) per input
  if (vm)
  {
    NSEEL_CODEHANDLE ch = NSEEL_code_compile_ex(vm, code, 0, 0);
    if (ch)
    {
      NSEEL_code_execute(ch);
      NSEEL_code_free(ch);
    }
    else
    {
      (void)NSEEL_code_getcodeerror(vm);
    }
    NSEEL_VM_free(vm);
  }
  free(code);
  return 0;
}
