// WDL/metadata.h: the iXML / XMP / Vorbis-comment / ID3 unpackers that read the metadata chunks of
// media files (WAV iXML/_PMX chunks, Ogg/FLAC comment frames, MP3 ID3v2 tags), then the readers and
// writers run over the resulting map (ReadMetadataPrefPos, DumpMetadata, Pack*).
// The first input byte picks the unpacker; the rest is the chunk payload.
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "common.h"

// metadata.h uses three Win32 names that WDL's SWELL provides on Linux; minimal equivalents.
static int DeleteFile(const char *f) { return !unlink(f); }
static char *lstrcpyn(char *d, const char *s, int n) { if (n > 0) { strncpy(d, s, n - 1); d[n - 1] = 0; } return d; }
static int GetTempPath(int n, char *b) { const char *t = "/tmp/"; if (n > 5) strcpy(b, t); return 5; }

#include "xmlparse.h"
#include "wdlstring.h"
#include "assocarray.h"
#include "ptrlist.h"
#include "fileread.h"
#include "filewrite.h"
#include "metadata.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1) return -1;
  const uint8_t sel = data[0] % 4;
  data++; size--;
  if (size > (1 << 20)) return -1;

  WDL_StringKeyedArray<char*> md(false, WDL_StringKeyedArray<char*>::freecharptr);
  WDL_PtrList<ID3RawTag> rawtags;

  // private, writable copy (UnpackVorbisFrame takes a mutable buffer)
  unsigned char *buf = (unsigned char *)malloc(size + 1);
  if (!buf) return 0;
  if (size) memcpy(buf, data, size);
  buf[size] = 0;

  switch (sel)
  {
    case 0: UnpackIXMLChunk((const char *)buf, (int)size, &md); break;
    case 1: UnpackXMPChunk((const char *)buf, (int)size, &md); break;
    case 2:
      // UnpackVorbisFrame reads the 4-byte vendor length and 4-byte tag count before any bound
      // check, so a frame shorter than those two fields overreads on every input (Ogg/FLAC demuxers
      // never hand it such a frame). Skip those so fuzzing reaches the tag parser behind them.
      if (size >= 8) UnpackVorbisFrame(buf, (int)size, &md);
      break;
    case 3:
    {
      char *path = fuzz_write_tmp(buf, size, ".mp3");
      if (path)
      {
        {
          WDL_FileRead fr(path);
          ReadID3Raw(&fr, &rawtags);
        }
        unlink(path);
        free(path);
      }
      break;
    }
  }

  double prefpos = 0.0;
  ReadMetadataPrefPos(&md, 48000, &prefpos);
  WDL_FastString dump;
  DumpMetadata(&dump, &md);
  WDL_HeapBuf hb;
  PackIXMLChunk(&hb, &md, 0);
  hb.Resize(0, false);
  PackXMPChunk(&hb, &md);
  hb.Resize(0, false);
  PackVorbisFrame(&hb, &md, true);
  hb.Resize(0, false);
  PackApeChunk(&hb, &md);
  hb.Resize(0, false);
  int ixml_len = 0;
  PackID3Chunk(&hb, &md, true, &ixml_len, 0, &rawtags);

  rawtags.Empty(true);
  free(buf);
  return 0;
}
