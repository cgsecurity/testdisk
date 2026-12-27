/*

    File: rundel_dst.h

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
#ifndef _RUNDEL_DST_H
#define _RUNDEL_DST_H
#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  RUNDEL_DST_OK=0,
  RUNDEL_DST_SAME,	/* dst is stored on the source */
  RUNDEL_DST_UNKNOWN,	/* can't determine where dst is stored */
  RUNDEL_DST_ERROR	/* dst isn't an existing directory */
} rundel_dst_t;

/* Check that writing to the directory dst can't modify the source.
 * Another partition of the source disk is considered as being on the source. */
rundel_dst_t rundel_dst_check(const char *source, const char *dst);

#ifdef __cplusplus
} /* closing brace for extern "C" */
#endif
#endif
