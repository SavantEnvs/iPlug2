// Shared helpers for the iPlug2/WDL fuzz harnesses.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Write the input to a fresh temp file (for APIs that only take a filename).
// Returns a malloc'd path the caller unlinks and frees, or NULL.
static char *fuzz_write_tmp(const uint8_t *data, size_t size, const char *suffix)
{
  const char *dir = getenv("TMPDIR");
  if (!dir || !*dir) dir = "/tmp";
  size_t n = strlen(dir) + strlen(suffix) + 32;
  char *path = (char *)malloc(n);
  if (!path) return NULL;
  snprintf(path, n, "%s/wdlfuzzXXXXXX%s", dir, suffix);
  int fd = mkstemps(path, (int)strlen(suffix));
  if (fd < 0) { free(path); return NULL; }
  size_t off = 0;
  while (off < size)
  {
    ssize_t w = write(fd, data + off, size - off);
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(fd);
  return path;
}
