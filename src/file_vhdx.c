/*

    File: file_vhdx.c

    Copyright (C) 2026 Marco Carraro <foss@marcocarraro.it>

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

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_vhdx)
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include "types.h"
#include "filegen.h"
#include "common.h"

/*@ requires valid_register_header_check(file_stat); */
static void register_header_check_vhdx(file_stat_t *file_stat);

const file_hint_t file_hint_vhdx= {
  .extension="vhdx",
  .description="Microsoft Virtual Hard Disk v2",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=1,
  .register_header_check=&register_header_check_vhdx
};

/* Format: [MS-VHDX], all values are little endian */
#define VHDX_MB		((uint64_t)1024*1024)
#define VHDX_TABLE_SIZE	65536
#define VHDX_MAX_ENTRIES	2047

static const unsigned char vhdx_guid_bat[16]={
  0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08 };
static const unsigned char vhdx_guid_metadata[16]={
  0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e };
static const unsigned char vhdx_guid_file_parameters[16]={
  0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b };
static const unsigned char vhdx_guid_sector_size[16]={
  0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f };

/* State of the file being recovered, reset on its first block */
static struct
{
  uint64_t log_end;
  uint64_t regions_end;
  uint64_t bat_off;
  uint64_t bat_len;
  uint64_t meta_off;
  uint64_t meta_len;
  uint64_t max_off;	/* highest block referenced by the BAT */
  uint64_t max_idx;	/* and its BAT index */
  uint64_t fp_off;
  uint64_t lss_off;
  uint32_t block_size;
  uint32_t sector_size;
  unsigned int rt_count;
  unsigned int rt_done;
  unsigned int meta_count;
} vhdx;

/* Current window: "half" bytes of the previous block, then the new block at offset "pos" */
typedef struct
{
  const unsigned char *buffer;
  uint64_t pos;
  unsigned int half;
} vhdx_window_t;

/* Return the structure of "size" <= 512 bytes at offset "off" if it ends in the new block,
 * so each structure is returned exactly once, even if it straddles two blocks */
/*@
  @ requires \valid_read(w);
  @ requires size <= 512 <= w->half;
  @ assigns \nothing;
  @*/
static const unsigned char *vhdx_get(const vhdx_window_t *w, const uint64_t off, const unsigned int size)
{
  if(off + size <= w->pos || off + size > w->pos + w->half)
    return NULL;
  return w->buffer + (off + w->half - w->pos);
}

/*@
  @ requires \valid_read(p + (0 .. 3));
  @ assigns \nothing;
  @*/
static uint32_t vhdx_le32(const unsigned char *p)
{
  uint32_t tmp;
  memcpy(&tmp, p, sizeof(tmp));
  return le32(tmp);
}

/*@
  @ requires \valid_read(p + (0 .. 7));
  @ assigns \nothing;
  @*/
static uint64_t vhdx_le64(const unsigned char *p)
{
  uint64_t tmp;
  memcpy(&tmp, p, sizeof(tmp));
  return le64(tmp);
}

/* A region (or the log) is 1 MiB aligned and located after the 1 MiB header section */
/*@ assigns \nothing; */
static int vhdx_is_valid_region(const uint64_t off, const uint64_t len)
{
  return off >= VHDX_MB && len > 0 && off % VHDX_MB == 0 && len % VHDX_MB == 0 &&
    len <= PHOTOREC_MAX_FILE_SIZE && off <= PHOTOREC_MAX_FILE_SIZE - len;
}

/* The two headers, only used to locate the log */
/*@
  @ requires \valid_read(w);
  @ assigns vhdx.log_end;
  @*/
static void vhdx_headers(const vhdx_window_t *w)
{
  unsigned int i;
  /*@
    @ loop assigns i, vhdx.log_end;
    @ loop variant 3 - i;
    @*/
  for(i=1; i<=2; i++)
  {
    const unsigned char *p=vhdx_get(w, (uint64_t)i*VHDX_TABLE_SIZE, 80);
    if(p!=NULL && memcmp(p, "head", 4)==0)
    {
      const uint32_t len=vhdx_le32(&p[68]);
      const uint64_t off=vhdx_le64(&p[72]);
      if(vhdx_is_valid_region(off, len) && vhdx.log_end < off + len)
        vhdx.log_end=off + len;
    }
  }
}

/* The region table at 192 KiB, or its copy at 256 KiB if the first one is damaged.
 * Their CRC32C is not checked. */
/*@
  @ requires \valid_read(w);
  @ assigns vhdx;
  @*/
static void vhdx_region_tables(const vhdx_window_t *w)
{
  unsigned int t;
  /*@
    @ loop assigns t, vhdx;
    @ loop variant 5 - t;
    @*/
  for(t=3; t<=4; t++)
  {
    const uint64_t table=(uint64_t)t*VHDX_TABLE_SIZE;
    const unsigned char *p;
    unsigned int i;
    if(vhdx.rt_done!=0 || w->pos + w->half <= table || w->pos >= table + VHDX_TABLE_SIZE)
      continue;
    p=vhdx_get(w, table, 16);
    if(p!=NULL && memcmp(p, "regi", 4)==0 && vhdx_le32(&p[8]) <= VHDX_MAX_ENTRIES)
    {
      vhdx.rt_count=vhdx_le32(&p[8]);
      vhdx.regions_end=0;
      vhdx.bat_off=0;
      vhdx.meta_off=0;
    }
    /*@
      @ loop assigns i, p, vhdx;
      @ loop variant vhdx.rt_count - i;
      @*/
    for(i=0; i<vhdx.rt_count; i++)
    {
      uint64_t off;
      uint64_t len;
      p=vhdx_get(w, table + 16 + 32*(uint64_t)i, 32);
      if(p==NULL)
        continue;
      off=vhdx_le64(&p[16]);
      len=vhdx_le32(&p[24]);
      if(!vhdx_is_valid_region(off, len))
      {
        vhdx.rt_count=0;
        break;
      }
      if(vhdx.regions_end < off + len)
        vhdx.regions_end=off + len;
      if(memcmp(p, vhdx_guid_bat, 16)==0)
      {
        vhdx.bat_off=off;
        vhdx.bat_len=len;
      }
      else if(memcmp(p, vhdx_guid_metadata, 16)==0)
      {
        vhdx.meta_off=off;
        vhdx.meta_len=len;
      }
      if(i+1==vhdx.rt_count && vhdx.bat_off!=0 && vhdx.meta_off!=0)
        vhdx.rt_done=1;
    }
    /* This copy has been fully read or rejected */
    if(w->pos + w->half >= table + 16 + 32*(uint64_t)vhdx.rt_count)
      vhdx.rt_count=0;
  }
}

/* Metadata table and the two items needed. Return 0 on inconsistency */
/*@
  @ requires \valid_read(w);
  @ assigns vhdx;
  @*/
static int vhdx_metadata(const vhdx_window_t *w)
{
  const unsigned char *p;
  unsigned int i;
  p=vhdx_get(w, vhdx.meta_off, 32);
  if(p!=NULL)
  {
    vhdx.meta_count=p[10] | (p[11]<<8);
    if(memcmp(p, "metadata", 8)!=0 || vhdx.meta_count > VHDX_MAX_ENTRIES)
      return 0;
  }
  /*@
    @ loop assigns i, p, vhdx.fp_off, vhdx.lss_off;
    @ loop variant vhdx.meta_count - i;
    @*/
  for(i=0; i<vhdx.meta_count; i++)
  {
    uint32_t off;
    uint32_t len;
    int is_fp;
    p=vhdx_get(w, vhdx.meta_off + 32 + 32*(uint64_t)i, 32);
    if(p==NULL)
      continue;
    is_fp=(memcmp(p, vhdx_guid_file_parameters, 16)==0);
    if(!is_fp && memcmp(p, vhdx_guid_sector_size, 16)!=0)
      continue;
    off=vhdx_le32(&p[16]);
    len=vhdx_le32(&p[20]);
    /* Items are stored after the 64 KiB table */
    if(off < VHDX_TABLE_SIZE || len < (is_fp ? 8u : 4u) || (uint64_t)off + len > vhdx.meta_len)
      return 0;
    if(is_fp)
      vhdx.fp_off=vhdx.meta_off + off;
    else
      vhdx.lss_off=vhdx.meta_off + off;
  }
  if(vhdx.fp_off!=0 && (p=vhdx_get(w, vhdx.fp_off, 8))!=NULL)
  {
    const uint32_t bs=vhdx_le32(p);
    if(bs < VHDX_MB || bs > 256*VHDX_MB || (bs & (bs-1))!=0)
      return 0;
    vhdx.block_size=bs;
  }
  if(vhdx.lss_off!=0 && (p=vhdx_get(w, vhdx.lss_off, 4))!=NULL)
  {
    vhdx.sector_size=vhdx_le32(p);
    if(vhdx.sector_size!=512 && vhdx.sector_size!=4096)
      return 0;
  }
  return 1;
}

/* Blocks don't overlap, so only the highest one matters: this way the block size,
 * stored in the metadata region, may be read after the BAT. Return 0 on inconsistency */
/*@
  @ requires \valid_read(w);
  @ assigns vhdx.max_off, vhdx.max_idx;
  @*/
static int vhdx_bat(const vhdx_window_t *w)
{
  const uint64_t end=vhdx.bat_off + vhdx.bat_len;
  uint64_t o=(w->pos > vhdx.bat_off ? w->pos : vhdx.bat_off);
  /*@
    @ loop assigns o, vhdx.max_off, vhdx.max_idx;
    @ loop variant w->pos + w->half - o;
    @*/
  for(; o < end && o < w->pos + w->half; o+=8)
  {
    const uint64_t entry=vhdx_le64(w->buffer + (o + w->half - w->pos));
    const unsigned int state=entry & 7;
    const uint64_t off=entry & ~(VHDX_MB-1);
    /* 4 is reserved; 5 is the "unmapped" state of the pre-1.0 specification */
    if(state==4)
      return 0;
    /* 6: fully present, 7: partially present */
    if(state < 6)
      continue;
    if(off < VHDX_MB || off > PHOTOREC_MAX_FILE_SIZE)
      return 0;
    if(vhdx.max_off < off)
    {
      vhdx.max_off=off;
      vhdx.max_idx=(o - vhdx.bat_off)/8;
    }
  }
  return 1;
}

/*@
  @ requires buffer_size >= 2*512;
  @ requires valid_data_check_param(buffer, buffer_size, file_recovery);
  @ ensures  valid_data_check_result(\result, file_recovery);
  @ assigns  file_recovery->calculated_file_size, vhdx;
  @*/
static data_check_t data_check_vhdx(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  const vhdx_window_t w={ .buffer=buffer, .pos=file_recovery->file_size, .half=buffer_size/2 };
  const uint64_t end=w.pos + w.half;
  uint64_t size=VHDX_MB;
  if(w.pos==0)
    memset(&vhdx, 0, sizeof(vhdx));
  vhdx_headers(&w);
  vhdx_region_tables(&w);
  if(end >= VHDX_MB && (vhdx.log_end==0 || vhdx.rt_done==0))
    return DC_ERROR;
  if(vhdx.rt_done!=0)
  {
    if(vhdx_metadata(&w)==0 || vhdx_bat(&w)==0)
      return DC_ERROR;
    if(size < vhdx.regions_end)
      size=vhdx.regions_end;
  }
  if(size < vhdx.log_end)
    size=vhdx.log_end;
  if(vhdx.max_off!=0)
  {
    /* Every (chunk ratio + 1)th BAT entry is a 1 MiB sector bitmap block,
     * only allocated for differencing disks */
    uint64_t block=VHDX_MB;
    if(vhdx.block_size!=0 && vhdx.sector_size!=0)
    {
      const uint64_t ratio=((uint64_t)vhdx.sector_size<<23) / vhdx.block_size;
      if(vhdx.max_idx % (ratio+1) != ratio)
        block=vhdx.block_size;
    }
    if(size < vhdx.max_off + block)
      size=vhdx.max_off + block;
  }
  if(size >= PHOTOREC_MAX_FILE_SIZE)
    return DC_ERROR;
  file_recovery->calculated_file_size=size;
  if(end < size)
    return DC_CONTINUE;
  /* The end has been reached: everything must have been found */
  if(vhdx.block_size==0 || vhdx.sector_size==0)
    return DC_ERROR;
  return DC_STOP;
}

/*@
  @ requires separation: \separated(&file_hint_vhdx, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures \result == 1;
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_vhdx(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  (void)buffer; (void)buffer_size; (void)safe_header_only; (void)file_recovery;
  reset_file_recovery(file_recovery_new);
  file_recovery_new->extension=file_hint_vhdx.extension;
  /* The structures are beyond this buffer, they are checked by data_check_vhdx() */
  file_recovery_new->calculated_file_size=VHDX_MB;
  file_recovery_new->data_check=&data_check_vhdx;
  file_recovery_new->file_check=&file_check_size;
  /*@ assert valid_file_recovery(file_recovery_new); */
  return 1;
}

static void register_header_check_vhdx(file_stat_t *file_stat)
{
  register_header_check(0, "vhdxfile", 8, &header_check_vhdx, file_stat);
}
#endif
