/*

    File: rundel_chk.c

    Copyright (C) 2026 Santiago Mogliazza

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write the Free Software Foundation, Inc., 51
    Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_STRINGS_H
#include <strings.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#include "types.h"
#include "common.h"
#include "rundel.h"
#include "rundel_chk.h"

static unsigned int get_be32(const unsigned char *p)
{
  return ((unsigned int)p[0]<<24)|((unsigned int)p[1]<<16)|((unsigned int)p[2]<<8)|p[3];
}

static unsigned int get_le32(const unsigned char *p)
{
  return ((unsigned int)p[3]<<24)|((unsigned int)p[2]<<16)|((unsigned int)p[1]<<8)|p[0];
}

static int read_at(FILE *file, const uint64_t offset, unsigned char *buffer, const size_t len)
{
#if defined(HAVE_FSEEKO) && !defined(__MINGW32__)
  if(fseeko(file, offset, SEEK_SET)!=0)
    return -1;
#else
  if(offset > 0x7fffffff || fseek(file, (long)offset, SEEK_SET)!=0)
    return -1;
#endif
  return (fread(buffer, 1, len, file)==len ? 0 : -1);
}

/* Walk the segments, check the markers in the entropy-coded data */
static rundel_check_t check_jpeg(FILE *file)
{
  int c;
  if(getc(file)!=0xff || getc(file)!=0xd8)
    return RUNDEL_CHECK_MISMATCH;
  c=getc(file);
  while(1)
  {
    int marker;
    if(c!=0xff)
      return RUNDEL_CHECK_MISMATCH;
    /* 0xff fill bytes are allowed */
    while((marker=getc(file))==0xff);
    if(marker==0xd9)
      return RUNDEL_CHECK_STRUCTURE;
    /* SOFx, DHT, DAC, SOS, DQT, DNL, DRI, DHP, EXP, APPx, COM */
    if(!((marker>=0xc0 && marker<=0xcf && marker!=0xc8) ||
	  (marker>=0xda && marker<=0xef) || marker==0xfe))
      return RUNDEL_CHECK_MISMATCH;
    {
      const int hi=getc(file);
      const int lo=getc(file);
      int len;
      if(hi==EOF || lo==EOF)
	return RUNDEL_CHECK_MISMATCH;
      len=(hi<<8)|lo;
      if(len<2)
	return RUNDEL_CHECK_MISMATCH;
      for(len-=2; len>0; len--)
	if(getc(file)==EOF)
	  return RUNDEL_CHECK_MISMATCH;
    }
    c=getc(file);
    if(marker==0xda)
    {
      while(1)
      {
	int next;
	while(c!=0xff)
	{
	  if(c==EOF)
	    return RUNDEL_CHECK_MISMATCH;
	  c=getc(file);
	}
	next=getc(file);
	while(next==0xff)
	  next=getc(file);
	if(next==0x00 || (next>=0xd0 && next<=0xd7))
	{
	  c=getc(file);
	  continue;
	}
	if(next==EOF)
	  return RUNDEL_CHECK_MISMATCH;
	/* Real marker, go back to the segment parser */
	ungetc(next, file);
	break;
      }
    }
  }
}

static rundel_check_t check_png(FILE *file, const uint64_t size)
{
  static const unsigned char png_header[8]= { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
  unsigned char buffer[8];
  uint64_t offset=8;
  if(read_at(file, 0, buffer, 8)<0 || memcmp(buffer, png_header, 8)!=0)
    return RUNDEL_CHECK_MISMATCH;
  while(offset + 12 <= size)
  {
    unsigned int i;
    if(read_at(file, offset, buffer, 8)<0)
      return RUNDEL_CHECK_MISMATCH;
    for(i=4; i<8; i++)
      if(!((buffer[i]>='a' && buffer[i]<='z') || (buffer[i]>='A' && buffer[i]<='Z')))
	return RUNDEL_CHECK_MISMATCH;
    offset+=(uint64_t)12 + get_be32(buffer);
    if(memcmp(&buffer[4], "IEND", 4)==0)
      return (offset<=size ? RUNDEL_CHECK_STRUCTURE : RUNDEL_CHECK_MISMATCH);
  }
  return RUNDEL_CHECK_MISMATCH;
}

/* MP4, MOV, 3GP, HEIC, CR3: list of atoms */
static rundel_check_t check_mov(FILE *file, const uint64_t size)
{
  static const char *first_atoms[]= { "ftyp", "moov", "mdat", "free", "skip", "wide", "pnot", NULL };
  unsigned char buffer[16];
  uint64_t offset=0;
  int moov=0;
  int ftyp=0;
  while(offset + 8 <= size)
  {
    uint64_t atom_size;
    unsigned int i;
    if(read_at(file, offset, buffer, 8)<0)
      return RUNDEL_CHECK_MISMATCH;
    if(offset==0)
    {
      for(i=0; first_atoms[i]!=NULL && memcmp(&buffer[4], first_atoms[i], 4)!=0; i++);
      if(first_atoms[i]==NULL)
	return RUNDEL_CHECK_MISMATCH;
      if(memcmp(&buffer[4], "ftyp", 4)==0)
	ftyp=1;
    }
    /* Padding after the last atom */
    if(moov>0 && get_be32(buffer)==0 && get_be32(&buffer[4])==0)
      return RUNDEL_CHECK_STRUCTURE;
    for(i=4; i<8; i++)
      if(buffer[i]<0x20 || (buffer[i]>=0x7f && buffer[i]!=0xa9))
	return RUNDEL_CHECK_MISMATCH;
    if(memcmp(&buffer[4], "moov", 4)==0 || memcmp(&buffer[4], "meta", 4)==0)
      moov=1;
    atom_size=get_be32(buffer);
    if(atom_size==0)
    { /* Last atom, up to the end of the file */
      offset=size;
      break;
    }
    if(atom_size==1)
    {
      if(read_at(file, offset+8, buffer, 8)<0)
	return RUNDEL_CHECK_MISMATCH;
      atom_size=((uint64_t)get_be32(buffer)<<32)|get_be32(&buffer[4]);
      if(atom_size<16)
	return RUNDEL_CHECK_MISMATCH;
    }
    else if(atom_size<8)
      return RUNDEL_CHECK_MISMATCH;
    if(atom_size > size - offset)
      return RUNDEL_CHECK_MISMATCH;
    offset+=atom_size;
  }
  if(offset==0)
    return RUNDEL_CHECK_MISMATCH;
  /* Without moov, the video can't be played */
  if(moov==0)
    return (ftyp>0 ? RUNDEL_CHECK_MISMATCH : RUNDEL_CHECK_HEADER);
  return RUNDEL_CHECK_STRUCTURE;
}

/* AVI, WAV, WebP: list of RIFF chunks. The content of the chunks isn't checked */
static rundel_check_t check_riff(FILE *file, const uint64_t size, const char *type)
{
  unsigned char buffer[12];
  if(size < 12 || read_at(file, 0, buffer, 12)<0 ||
      memcmp(buffer, "RIFF", 4)!=0 || memcmp(&buffer[8], type, 4)!=0)
    return RUNDEL_CHECK_MISMATCH;
  {
    const uint64_t end=(uint64_t)8+get_le32(&buffer[4]);
    if(end > size)
      return RUNDEL_CHECK_MISMATCH;
    /* AVI 2.0 have several RIFF lists */
    if(end + 12 <= size && memcmp(type, "AVI ", 4)==0)
    {
      if(read_at(file, (end+1)/2*2, buffer, 4)==0 && memcmp(buffer, "RIFF", 4)!=0 &&
	  memcmp(buffer, "JUNK", 4)!=0 && get_le32(buffer)!=0)
	return RUNDEL_CHECK_MISMATCH;
    }
  }
  return RUNDEL_CHECK_HEADER;
}

typedef struct
{
  const char *extension;
  const char *magic;
  unsigned int len;
} magic_t;

static const magic_t magics[]=
{
  { "3fr",	"II*\0", 4 },
  { "3fr",	"MM\0*", 4 },
  { "arw",	"II*\0", 4 },
  { "bmp",	"BM", 2 },
  { "cr2",	"II*\0", 4 },
  { "dng",	"II*\0", 4 },
  { "dng",	"MM\0*", 4 },
  { "docx",	"PK\003\004", 4 },
  { "erf",	"MM\0*", 4 },
  { "gif",	"GIF8", 4 },
  { "kdc",	"MM\0*", 4 },
  { "mef",	"MM\0*", 4 },
  { "mkv",	"\x1a\x45\xdf\xa3", 4 },
  { "nef",	"II*\0", 4 },
  { "nef",	"MM\0*", 4 },
  { "nrw",	"II*\0", 4 },
  { "orf",	"IIR", 3 },
  { "orf",	"MMO", 3 },
  { "pdf",	"%PDF-", 5 },
  { "pef",	"II*\0", 4 },
  { "pef",	"MM\0*", 4 },
  { "pptx",	"PK\003\004", 4 },
  { "raf",	"FUJIFILM", 8 },
  { "rw2",	"IIU\0", 4 },
  { "sr2",	"II*\0", 4 },
  { "sr2",	"MM\0*", 4 },
  { "srw",	"II*\0", 4 },
  { "tif",	"II*\0", 4 },
  { "tif",	"MM\0*", 4 },
  { "tiff",	"II*\0", 4 },
  { "tiff",	"MM\0*", 4 },
  { "webm",	"\x1a\x45\xdf\xa3", 4 },
  { "x3f",	"FOVb", 4 },
  { "xlsx",	"PK\003\004", 4 },
  { "zip",	"PK", 2 },
  { NULL, NULL, 0 }
};

static int is_one_of(const char *extension, const char * const *list)
{
  unsigned int i;
  for(i=0; list[i]!=NULL; i++)
    if(strcasecmp(extension, list[i])==0)
      return 1;
  return 0;
}

rundel_check_t rundel_check_content(FILE *file, const uint64_t size, const char *name)
{
  static const char * const ext_jpeg[]= { "jpg", "jpeg", "jpe", "thm", NULL };
  static const char * const ext_mov[]= { "mp4", "mov", "3gp", "3g2", "m4v", "m4a", "heic", "heif", "cr3", "qt", NULL };
  const char *extension=strrchr(name, '.');
  unsigned char buffer[8];
  unsigned int i;
  int known=0;
  if(extension==NULL || size==0)
    return RUNDEL_CHECK_NONE;
  extension++;
  rewind(file);
  if(is_one_of(extension, ext_jpeg))
    return check_jpeg(file);
  if(strcasecmp(extension, "png")==0)
    return check_png(file, size);
  if(is_one_of(extension, ext_mov))
    return check_mov(file, size);
  if(strcasecmp(extension, "avi")==0)
    return check_riff(file, size, "AVI ");
  if(strcasecmp(extension, "wav")==0)
    return check_riff(file, size, "WAVE");
  if(strcasecmp(extension, "webp")==0)
    return check_riff(file, size, "WEBP");
  memset(buffer, 0, sizeof(buffer));
  if(fread(buffer, 1, sizeof(buffer), file)==0)
    return RUNDEL_CHECK_NONE;
  for(i=0; magics[i].extension!=NULL; i++)
  {
    if(strcasecmp(extension, magics[i].extension)==0)
    {
      known=1;
      if(size >= magics[i].len && memcmp(buffer, magics[i].magic, magics[i].len)==0)
	return RUNDEL_CHECK_HEADER;
    }
  }
  return (known>0 ? RUNDEL_CHECK_MISMATCH : RUNDEL_CHECK_NONE);
}
