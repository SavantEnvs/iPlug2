// Known-answer self-test for the parsers the fuzz targets exercise. Each check feeds a fixed input
// through the same public API the harness uses and compares the decoded result with the expected
// value. Prints "PASS <name>" / "FAIL <name>" per check; mayhem/test.sh counts them.
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
static int DeleteFile(const char *f) { return !unlink(f); }
static char *lstrcpyn(char *d, const char *s, int n) { if (n > 0) { strncpy(d, s, n - 1); d[n - 1] = 0; } return d; }
static int GetTempPath(int n, char *b) { if (n > 5) strcpy(b, "/tmp/"); return 5; }
#include "xmlparse.h"
#include "jsonparse.h"
#include "wdlstring.h"
#include "assocarray.h"
#include "ptrlist.h"
#include "fileread.h"
#include "filewrite.h"
#include "metadata.h"
#include "audiobuffercontainer.h"
#include "lineparse.h"
#include "projectcontext.h"
#include "ns-eel.h"
#include "lice/lice.h"
#include "IPlugOSC_msg.h"
#define NANOSVG_IMPLEMENTATION
#include "nanosvg.h"

extern "C" void NSEEL_HOSTSTUB_EnterMutex() { }
extern "C" void NSEEL_HOSTSTUB_LeaveMutex() { }

static int g_fail = 0;
static bool streq(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }
static void check(const char *name, bool ok)
{
  printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) g_fail++;
}

static double eel_eval(const char *code, const char *var)
{
  NSEEL_VMCTX vm = NSEEL_VM_alloc();
  EEL_F *v = NSEEL_VM_regvar(vm, var);
  double r = NAN;
  NSEEL_CODEHANDLE ch = NSEEL_code_compile_ex(vm, code, 0, 0);
  if (ch) { NSEEL_code_execute(ch); r = *v; NSEEL_code_free(ch); }
  NSEEL_VM_free(vm);
  return r;
}

static const unsigned char kPNG[] = { 0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x02,0x08,0x06,0x00,0x00,0x00,0x9d,0x74,0x66,0x1a,0x00,0x00,0x00,0x11,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0xf8,0xcf,0xc0,0xf0,0x1f,0x86,0x19,0x90,0x39,0x00,0x9b,0x7e,0x0b,0xf5,0x72,0xb0,0xb9,0x3c,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82 };

int main()
{
  setvbuf(stdout, NULL, _IONBF, 0);
  NSEEL_init();
  check("eel2_arith", eel_eval("x = 3*4 + 1;", "x") == 13.0);
  check("eel2_loop", eel_eval("x = 0; i = 0; loop(10, x += i; i += 1;);", "x") == 45.0);
  check("eel2_func", eel_eval("function f(a) ( a*a; ); x = f(7) + sqrt(16);", "x") == 53.0);
  check("eel2_while_mem", eel_eval("i = 0; while (i < 5) ( buf[i] = i*2; i += 1; ); x = buf[4] + buf[3];", "x") == 14.0);
  {
    NSEEL_VMCTX vm = NSEEL_VM_alloc();
    NSEEL_CODEHANDLE ch = NSEEL_code_compile_ex(vm, "x = (3 + ;", 0, 0);
    check("eel2_syntax_error", ch == NULL && NSEEL_code_getcodeerror(vm) != NULL);
    if (ch) NSEEL_code_free(ch);
    NSEEL_VM_free(vm);
  }

  {
    const char *xml = "<?xml version=\"1.0\"?><root id=\"r1\" k=\"a&amp;b\"><item n=\"1\">hello</item><item n=\"2\"/></root>";
    wdl_xml_parser p(xml, (int)strlen(xml));
    const char *err = p.parse();
    bool ok = !err && p.element_root && streq(p.element_root->name, "root") &&
      streq(p.element_root->get_attribute("k", ""), "a&b") && p.element_root->elements.GetSize() == 2 &&
      streq(p.element_root->elements.Get(0)->value.Get(), "hello") &&
      streq(p.element_root->get_element_by_name("item", 1)->get_attribute("n", ""), "2");
    check("xml_tree", ok);
    wdl_xml_parser bad("<a><b></a>", 10);
    check("xml_mismatch_error", bad.parse() != NULL);
  }

  {
    const char *js = "{\"name\":\"a\\u0041\\n\",\"list\":[1,2.5,true,null],\"o\":{\"k\":\"v\"}}";
    wdl_json_parser p;
    wdl_json_element *r = p.parse(js, (int)strlen(js));
    bool ok = r && r->is_object() && streq(r->get_string_by_name("name"), "aA\n") &&
      r->get_item_by_name("list") && r->get_item_by_name("list")->is_array() &&
      streq(r->get_item_by_name("list")->enum_item(1)->get_string_value(true), "2.5") &&
      streq(r->get_item_by_name("o")->get_string_by_name("k"), "v");
    check("json_tree", ok);
    p.dispose_element(r);
    wdl_json_parser p2;
    wdl_json_element *r2 = p2.parse("[1,", 3);
    check("json_syntax_error", p2.m_err != NULL && streq(p2.m_err, "Unexpected EOF"));
    p2.dispose_element(r2);
  }

  {
    WDL_StringKeyedArray<char*> md(false, WDL_StringKeyedArray<char*>::freecharptr);
    const char *ixml = "<BWFXML><PROJECT>myproj</PROJECT><BEXT><BWF_TIME_REFERENCE_LOW>96000</BWF_TIME_REFERENCE_LOW>"
                       "<BWF_TIME_REFERENCE_HIGH>0</BWF_TIME_REFERENCE_HIGH></BEXT></BWFXML>";
    bool ok = UnpackIXMLChunk(ixml, (int)strlen(ixml), &md);
    const char *proj = md.Get("IXML:PROJECT");
    double pos = 0.0;
    bool ok2 = ReadMetadataPrefPos(&md, 48000, &pos);
    check("metadata_ixml_unpack", ok && proj && streq(proj, "myproj"));
    check("metadata_prefpos", ok2 && fabs(pos - 2.0) < 1e-9);
    WDL_HeapBuf hb;
    int n = PackIXMLChunk(&hb, &md, 0);
    WDL_StringKeyedArray<char*> md2(false, WDL_StringKeyedArray<char*>::freecharptr);
    bool ok3 = n > 0 && UnpackIXMLChunk((const char *)hb.Get(), n, &md2) && md2.Get("IXML:PROJECT") &&
      streq(md2.Get("IXML:PROJECT"), "myproj");
    check("metadata_ixml_roundtrip", ok3);
  }

  {
    ChannelPinMapper m;
    m.SetNPins(2);
    m.SetNChannels(4);
    m.ClearPin(0); m.SetPin(0, 3, true);
    int len = 0;
    const char *st = m.SaveStateNew(&len);
    ChannelPinMapper m2;
    bool ok = st && m2.LoadState(st, len) && m2.GetNPins() == 2 && m2.GetPin(0, 3) && !m2.GetPin(0, 0) &&
      !m2.IsStraightPassthrough();
    check("pinmapper_roundtrip", ok);
  }

  {
    WDL_HeapBuf hb;
    const char *txt = "TRACK \"my name\" 1.5 42\n<BIN\n  AQIDBA==\n>\n";
    memcpy(hb.Resize((int)strlen(txt)), txt, strlen(txt));
    ProjectStateContext *ctx = ProjectCreateMemCtx_Read(&hb);
    LineParser lp;
    bool ok = ProjectContext_GetNextLine(ctx, &lp) && lp.getnumtokens() == 4 &&
      streq(lp.gettoken_str(1), "my name") && lp.gettoken_float(2) == 1.5 && lp.gettoken_int(3) == 42;
    WDL_HeapBuf bin;
    bool ok2 = ProjectContext_GetNextLine(ctx, &lp) && streq(lp.gettoken_str(0), "<BIN") &&
      cfg_decode_binary(ctx, &bin) == 0 && bin.GetSize() == 4 && ((unsigned char *)bin.Get())[3] == 4;
    delete ctx;
    check("projectcontext_tokens", ok);
    check("projectcontext_base64", ok2);
  }

  {
    LICE_IBitmap *bm = LICE_LoadPNGFromMemory(kPNG, (int)sizeof(kPNG));
    bool ok = bm && bm->getWidth() == 3 && bm->getHeight() == 2 &&
      LICE_GETR(bm->getBits()[0]) == 255 && LICE_GETG(bm->getBits()[0]) == 0;
    check("lice_png_decode", ok);
    delete bm;
    check("lice_png_reject", LICE_LoadPNGFromMemory("notapng", 7) == NULL);
  }

  {
    char svg[] = "<svg width=\"20\" height=\"10\"><rect x=\"1\" y=\"1\" width=\"5\" height=\"5\" fill=\"#ff0000\"/></svg>";
    NSVGimage *img = nsvgParse(svg, "px", 96.0f);
    bool ok = img && img->width == 20.0f && img->height == 10.0f && img->shapes && img->shapes->fill.color == 0xff0000ffu;
    check("nanosvg_parse", ok);
    if (img) nsvgDelete(img);
  }

  {
    // "/a/b\0\0\0\0" ",if\0" int 7, float 1.0
    unsigned char pkt[] = { '/','a','/','b',0,0,0,0, ',','i','f',0, 0,0,0,7, 0x3f,0x80,0,0 };
    iplug::OscMessageRead msg((char *)pkt, (int)sizeof(pkt));
    const int nargs = msg.GetNumArgs();
    const bool okm = streq(msg.GetMessage(), "/a/b");
    const char *w1 = msg.PopWord();
    bool okw = w1 && streq(w1, "a");
    const int *iv = msg.PopIntArg(false);
    const float *fv = msg.PopFloatArg(false);
    check("osc_parse", nargs == 2 && okm && okw && iv && *iv == 7 && fv && *fv == 1.0f);
  }

  printf("selftest: %d failed\n", g_fail);
  return g_fail ? 1 : 0;
}
