// wdl_json_parser (WDL/jsonparse.h): tokenizer, string unescaping, element tree.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "jsonparse.h"

static size_t walk(const wdl_json_element *e, int depth)
{
  if (!e || depth > 4096) return 0;
  size_t n = 0;
  const char *s = e->get_string_value(true);
  if (s) n += strlen(s);
  for (int x = 0; e->enum_item(x); x++)
  {
    const char *nm = e->enum_item_name(x);
    if (nm) { n += strlen(nm); n += e->get_item_by_name(nm) != NULL; }
    n += walk(e->enum_item(x), depth + 1);
  }
  return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  wdl_json_parser p;
  wdl_json_element *root = p.parse((const char *)data, (int)size);
  volatile size_t sink = walk(root, 0);
  (void)sink;
  p.dispose_element(root);
  return 0;
}
