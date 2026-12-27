/*

    File: rundel_chk.h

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
#ifndef _RUNDEL_CHK_H
#define _RUNDEL_CHK_H
#ifdef __cplusplus
extern "C" {
#endif

/* Compare the content of a recovered file with what is expected from its
 * extension. It can prove that a file is damaged, not that it is intact. */
rundel_check_t rundel_check_content(FILE *file, const uint64_t size, const char *name);

#ifdef __cplusplus
} /* closing brace for extern "C" */
#endif
#endif
