// wdl_turtle_parser (WDL/turtleparse.h): RDF Turtle, the LV2 manifest/ttl format — prefixes, IRIs,
// escapes, literals, nested [] lists and () collections.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "turtleparse.h"

static size_t walk(WDL_PtrList<wdl_turtle_pair> *l, int depth)
{
  if (!l || depth > 4096) return 0;
  size_t n = 0;
  for (int i = 0; i < l->GetSize(); i++)
  {
    wdl_turtle_pair *p = l->Get(i);
    if (!p) continue;
    if (p->get_verb()) n += strlen(p->get_verb());
    if (p->get_resource()) n += strlen(p->get_resource());
    if (p->get_literal()) n += strlen(p->get_literal());
    if (p->get_literal_type()) n += strlen(p->get_literal_type());
    n += walk(p->get_list(), depth + 1) + walk(p->get_collection(), depth + 1);
  }
  return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > (1 << 20)) return -1;
  wdl_turtle_parser p;
  p.parse((const char *)data, (const char *)data + size, "file:///plugin/");
  volatile size_t sink = 0;
  for (int i = 0; i < p.objects.GetSize(); i++)
  {
    const char *key = NULL;
    wdl_turtle_pair *o = p.objects.Enumerate(i, &key);
    if (key) sink += strlen(key);
    if (o) sink += walk(o->get_list(), 0) + walk(o->get_collection(), 0);
  }
  (void)sink;
  return 0;
}
