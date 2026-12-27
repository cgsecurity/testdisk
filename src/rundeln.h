/*

    File: rundeln.h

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
#ifndef _RUNDELN_H
#define _RUNDELN_H
#ifdef __cplusplus
extern "C" {
#endif

/* Recursive undelete: user interface and command line.
 *
 * Command line, dest must be the last parameter:
 *   recursiveundelete[,preview][,ext=jpg+png][,unverifieddest],dest=directory
 */
void recursive_undelete_part(const disk_t *disk, const partition_t *partition, const int verbose, char **current_cmd);

/* Result of the last recursive undelete run from the command line:
 * message or NULL, *exit_status is 0 if it has been completed */
const char *recursive_undelete_cli_result(int *exit_status);

#ifdef __cplusplus
} /* closing brace for extern "C" */
#endif
#endif
