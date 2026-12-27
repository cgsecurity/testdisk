/*

    File: file_pcap.c

    Copyright (C) 2008 Christophe GRENIER <grenier@cgsecurity.org>
  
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

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_pcap)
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
static void register_header_check_pcap(file_stat_t *file_stat);

const file_hint_t file_hint_pcap= {
  .extension="pcap",
  .description="tcpdump capture file",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=1,
  .register_header_check=&register_header_check_pcap
};

/*@
  @ requires file_recovery->data_check == &data_check_pcapng;
  @ requires valid_data_check_param(buffer, buffer_size, file_recovery);
  @ ensures  valid_data_check_result(\result, file_recovery);
  @ assigns  file_recovery->calculated_file_size, file_recovery->data_check_tmp;
  @*/
static data_check_t data_check_pcapng(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  /* calculated_file_size: end of the last block whose two lengths match
   * data_check_tmp: bit 0 = big endian section, other bits = length of the block being checked (a multiple of 4) */
  const uint64_t end=file_recovery->file_size + buffer_size/2;
  /*@
    @ loop assigns file_recovery->calculated_file_size, file_recovery->data_check_tmp;
    @ loop variant end - file_recovery->calculated_file_size;
    @*/
  for(;;)
  {
    const uint64_t pos=file_recovery->calculated_file_size;
    unsigned int big=file_recovery->data_check_tmp & 1;
    unsigned int len=file_recovery->data_check_tmp & ~1u;
    unsigned int i;
    if(len==0)
    {
      uint32_t type;
      if(pos + buffer_size/2 < file_recovery->file_size)
        return DC_STOP;
      if(pos + 12 > end)
        return DC_CONTINUE;
      i=pos + buffer_size/2 - file_recovery->file_size;
      type=le32(*(const uint32_t *)&buffer[i]);
      /* Section Header Block: its type is a palindrome and it sets the endianness */
      if(type==0x0a0d0d0a)
      {
        const uint32_t magic=le32(*(const uint32_t *)&buffer[i+8]);
        if(magic!=0x1a2b3c4d && magic!=0x4d3c2b1a)
          return DC_STOP;
        big=(magic==0x4d3c2b1a);
      }
      len=(big ? be32(*(const uint32_t *)&buffer[i+4]) : le32(*(const uint32_t *)&buffer[i+4]));
      if(len%4!=0 || len < (type==0x0a0d0d0a ? 28 : 12))
        return DC_STOP;
      file_recovery->data_check_tmp=len | big;
    }
    /* The block may be bigger than the buffer, wait for its trailing length */
    if(pos + len > end)
      return DC_CONTINUE;
    i=pos + len - 4 + buffer_size/2 - file_recovery->file_size;
    if((big ? be32(*(const uint32_t *)&buffer[i]) : le32(*(const uint32_t *)&buffer[i])) != len)
      return DC_STOP;
    file_recovery->calculated_file_size=pos + len;
    file_recovery->data_check_tmp=big;
  }
}

/*@
  @ requires separation: \separated(&file_hint_pcap, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @*/
static int header_check_pcapng(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  const uint32_t magic=le32(*(const uint32_t *)&buffer[8]);
  /* Byte-order magic followed by major version 1 */
  if(!(magic==0x1a2b3c4d && buffer[12]==1 && buffer[13]==0) &&
      !(magic==0x4d3c2b1a && buffer[12]==0 && buffer[13]==1))
    return 0;
  /* A new section where the current file expects its next block, or inside one of
   * its blocks, belongs to this file. Two files stored without any gap can't be
   * told apart from one file with two sections. */
  if(file_recovery->file_stat!=NULL &&
      file_recovery->data_check==&data_check_pcapng &&
      file_recovery->calculated_file_size>0 &&
      (file_recovery->data_check_tmp>1 || file_recovery->calculated_file_size==file_recovery->file_size))
  {
    header_ignored(file_recovery_new);
    return 0;
  }
  reset_file_recovery(file_recovery_new);
#ifdef DJGPP
  file_recovery_new->extension="pcn";
#else
  file_recovery_new->extension="pcapng";
#endif
  file_recovery_new->min_filesize=28;
  if(file_recovery_new->blocksize >= 14)
  {
    file_recovery_new->data_check=&data_check_pcapng;
    file_recovery_new->file_check=&file_check_size;
  }
  return 1;
}

/*@
  @ requires separation: \separated(&file_hint_pcap, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_pcap(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  reset_file_recovery(file_recovery_new);
#ifdef DJGPP
  file_recovery_new->extension="pcp";
#else
  file_recovery_new->extension=file_hint_pcap.extension;
#endif
  /*@ assert valid_read_string(file_recovery_new->extension); */
  /*@ assert valid_file_recovery(file_recovery_new); */
  return 1;
}

static void register_header_check_pcap(file_stat_t *file_stat)
{
  static const unsigned char pcap_le_header1[6]	= {0xd4, 0xc3, 0xb2, 0xa1, 0x01, 0x00};
  static const unsigned char pcap_le_header2[6]	= {0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00};
  static const unsigned char pcapng_header[4]	= {0x0a, 0x0d, 0x0d, 0x0a};
  register_header_check(0, pcapng_header, sizeof(pcapng_header), &header_check_pcapng, file_stat);
  register_header_check(0, pcap_le_header1, sizeof(pcap_le_header1), &header_check_pcap, file_stat);
#ifndef DISABLED_FOR_FRAMAC
  register_header_check(0, pcap_le_header2, sizeof(pcap_le_header2), &header_check_pcap, file_stat);
#endif
}
#endif
