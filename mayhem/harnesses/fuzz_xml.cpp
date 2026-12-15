// wdl_xml_parser (WDL/xmlparse.h): elements, attributes, entities, DOCTYPE, CDATA, <? ?> metadata.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "xmlparse.h"

static size_t walk(const wdl_xml_element *e, int depth)
{
  if (!e || depth > 4096) return 0;
  size_t n = strlen(e->name) + e->value.GetLength();
  for (int x = 0; x < e->attributes.GetSize(); x++)
  {
    char *key = NULL;
    const char *v = e->attributes.Enumerate(x, &key);
    if (key) n += strlen(key);
    if (v) n += strlen(v);
  }
  for (int x = 0; x < e->elements.GetSize(); x++) n += walk(e->elements.Get(x), depth + 1);
  return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1 || size > (1 << 20)) return -1;
  const bool sort_attr = data[0] & 1;
  wdl_xml_parser p((const char *)data + 1, (int)size - 1, sort_attr);
  const char *err = p.parse();
  volatile size_t sink = 0;
  if (!err)
  {
    sink += walk(p.element_xml, 0) + walk(p.element_root, 0);
    for (int x = 0; x < p.element_root_meta.GetSize(); x++) sink += walk(p.element_root_meta.Get(x), 0);
    if (p.element_root) sink += (size_t)(p.element_root->get_attribute("id") != NULL);
  }
  (void)sink;
  return 0;
}
