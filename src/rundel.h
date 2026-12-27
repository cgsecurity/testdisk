/*

    File: rundel.h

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
#ifndef _RUNDEL_H
#define _RUNDEL_H
#ifdef __cplusplus
extern "C" {
#endif

/* Recursive undelete engine (FAT16)
 *
 * The engine never writes to the source: it only uses disk->pread().
 * It has no user interface, progress and cancellation go through a callback.
 *
 * 1. rundel_scan()    list the deleted entries and forecast what can be recovered
 * 2. rundel_open_session() create a new directory, never on the source
 * 3. rundel_recover() copy the files to the session directory
 * 4. rundel_report()  see rundel_report.h
 */

typedef enum {
  RUNDEL_OK=0,
  RUNDEL_STOPPED=1,		/* Stopped by the user */
  RUNDEL_ERR_IO=-1,		/* The filesystem metadata can't be read */
  RUNDEL_ERR_UNSUPPORTED=-2,	/* Not a FAT16 filesystem */
  RUNDEL_ERR_INVALID=-3,	/* Boot sector is invalid */
  RUNDEL_ERR_DST=-4,		/* Can't write to the destination */
  RUNDEL_ERR_NOSPACE=-5		/* Destination is full */
} rundel_result_t;

typedef enum {
  RUNDEL_ST_PENDING=0,		/* Not processed (preview, filtered out or stopped) */
  RUNDEL_ST_RECOVERED,		/* Data read without any known problem */
  RUNDEL_ST_PARTIAL,		/* Data saved but there is evidence that some may be wrong */
  RUNDEL_ST_FAILED,		/* Error while reading or writing the data */
  RUNDEL_ST_UNRECOVERABLE,	/* Data can't be reliably located, nothing has been written */
  RUNDEL_ST_DUPLICATE,		/* Same data as another deleted entry */
  RUNDEL_ST_NBR
} rundel_status_t;

typedef enum {
  RUNDEL_METHOD_NONE=0,
  RUNDEL_METHOD_EMPTY,		/* 0-byte file */
  RUNDEL_METHOD_CHAIN,		/* FAT chain still present */
  RUNDEL_METHOD_CONTIGUOUS,	/* FAT chain lost, file assumed to be contiguous */
  RUNDEL_METHOD_SKIP_USED,	/* Contiguous, clusters used by older files skipped */
  RUNDEL_METHOD_ZERO_USED	/* Contiguous, clusters reused by other data zero-filled */
} rundel_method_t;

typedef enum {
  RUNDEL_CHECK_NONE=0,		/* Content not checked, unknown file format */
  RUNDEL_CHECK_HEADER,		/* Header matches the file extension */
  RUNDEL_CHECK_STRUCTURE,	/* The file structure is consistent */
  RUNDEL_CHECK_MISMATCH		/* Content doesn't match the extension or is damaged */
} rundel_check_t;

/* Reasons and warnings */
#define RUNDEL_W_INVALID_ENTRY		0x000001	/* corrupted directory entry */
#define RUNDEL_W_BAD_START		0x000002	/* start cluster is out of range */
#define RUNDEL_W_BAD_SIZE		0x000004	/* file size is bigger than the filesystem */
#define RUNDEL_W_START_REUSED		0x000008	/* start cluster is used by another file */
#define RUNDEL_W_CLUSTERS_REUSED	0x000010	/* some clusters are used by another file */
#define RUNDEL_W_CONFLICT		0x000020	/* some clusters are claimed by another deleted entry */
#define RUNDEL_W_TRUNCATED		0x000040	/* end of file is missing */
#define RUNDEL_W_READ_ERROR		0x000080	/* unreadable sectors have been zero-filled */
#define RUNDEL_W_FAT_MISMATCH		0x000100	/* both FATs disagree about some clusters */
#define RUNDEL_W_BAD_CHAIN		0x000200	/* FAT chain doesn't match the file size */
#define RUNDEL_W_ASSUMED_CONTIGUOUS	0x000400	/* no FAT chain: undetectable if it was fragmented */
#define RUNDEL_W_CONTENT_MISMATCH	0x000800	/* content check has failed */
#define RUNDEL_W_BLANK			0x001000	/* only 0x00 or 0xff bytes */
#define RUNDEL_W_PATH_UNCERTAIN		0x002000	/* the original directory may be another one */
#define RUNDEL_W_BAD_DATE		0x004000	/* no valid timestamp */
#define RUNDEL_W_WRITE_ERROR		0x008000	/* can't write the file */
#define RUNDEL_W_DIR_INCOMPLETE		0x010000	/* more files may have been in this directory */
#define RUNDEL_W_NOT_A_DIR		0x020000	/* cluster doesn't hold this directory anymore */
#define RUNDEL_W_STILL_EXISTS		0x040000	/* the same file still exists, renamed or moved */
#define RUNDEL_W_OWNER_UNKNOWN		0x080000	/* existing files couldn't be all listed */
#define RUNDEL_W_NBR			20

/* Run of clusters, start==0: data not available */
typedef struct
{
  unsigned int start;
  unsigned int nbr;
} rundel_extent_t;

typedef struct
{
  unsigned int id;
  char *path;			/* Original path, sanitized */
  const char *name;		/* Filename, points into path */
  int is_dir;
  int deleted_parent;		/* Found in a deleted directory */
  unsigned int attr;		/* FAT attributes */
  unsigned int cluster;
  uint64_t size;
  time_t mtime;
  time_t ctime;
  time_t atime;
  uint64_t entry_offset;	/* Location of the directory entry on the source */
  rundel_status_t forecast;
  rundel_status_t status;
  rundel_method_t method;
  rundel_check_t check;
  unsigned int warnings;
  rundel_extent_t *extents;
  unsigned int extents_nbr;
  uint64_t missing_size;	/* Bytes not available (zero-filled or truncated) */
  uint64_t written_size;
  int selected;			/* Matches the extension filter */
  const char *related;		/* Path of the file using the same data, may be NULL */
  char *output;			/* Path relative to the session directory, may be NULL */
} rundel_entry_t;

typedef struct
{
  unsigned int dirs;		/* directories traversed */
  unsigned int dirs_deleted;	/* deleted directories traversed */
  unsigned int dirs_deleted_lost;
  unsigned int dirs_errors;
  unsigned int files_live;
  unsigned int found;		/* deleted files */
  unsigned int ignored;		/* deleted entries without usable information */
  unsigned int selected;
  unsigned int done;
  unsigned int by_status[RUNDEL_ST_NBR];
  uint64_t bytes_total;
  uint64_t bytes_done;
} rundel_stats_t;

typedef enum { RUNDEL_PHASE_SCAN, RUNDEL_PHASE_RECOVER } rundel_phase_t;

typedef struct rundel_struct rundel_t;

/* Return non-zero to stop */
typedef int (*rundel_progress_t)(void *user, rundel_phase_t phase, const rundel_stats_t *stats, const char *path);

struct rundel_struct
{
  disk_t *disk;
  uint64_t part_offset;
  /* Filesystem */
  unsigned int sector_size;
  unsigned int cluster_size;
  unsigned int no_of_cluster;	/* Valid clusters: 2 .. no_of_cluster+1 */
  unsigned int fats;
  unsigned int fat_mismatch;	/* Number of clusters with a different value in FAT1 and FAT2 */
  uint64_t root_offset;
  unsigned int root_size;
  uint64_t data_offset;
  char volume_id[10];
  char volume_label[12];
  /* Result */
  rundel_entry_t **entries;
  unsigned int entries_nbr;
  rundel_stats_t stats;
  time_t time_start;
  time_t time_end;
  time_t time_recover;		/* 0: preview */
  rundel_result_t result;
  char *session_dir;
  int dst_unverified;		/* Couldn't check if destination and source are different */
  /* Private */
  rundel_progress_t progress;
  void *progress_user;
  struct rundel_private *priv;
};

rundel_t *rundel_new(disk_t *disk, const partition_t *partition, rundel_progress_t progress, void *user);
void rundel_free(rundel_t *ru);

/* List the deleted entries */
rundel_result_t rundel_scan(rundel_t *ru);

/* Only recover the files having one of the extensions, ie "jpg,png,mp4".
 * NULL or "" select all files. Return the number of selected files */
unsigned int rundel_select(rundel_t *ru, const char *extensions);

/* Create a new directory in dst, it never reuses an existing one.
 * Refuse to do it if dst is stored on the source. */
rundel_result_t rundel_open_session(rundel_t *ru, const char *dst);

/* Recover the selected files in the session directory */
rundel_result_t rundel_recover(rundel_t *ru);

/* Number of selected files by status, files filtered out are pending.
 * Before the recovery, use the forecast. */
void rundel_count(const rundel_t *ru, unsigned int nbr[RUNDEL_ST_NBR]);

/* Number of recovered files whose content can't be confirmed (confidence isn't high).
 * If another file, also deleted since, has overwritten one of them, FAT keeps no trace of it. */
unsigned int rundel_count_unverified(const rundel_t *ru);

const char *rundel_status_name(const rundel_status_t status);
const char *rundel_method_name(const rundel_method_t method);
const char *rundel_check_name(const rundel_check_t check);
const char *rundel_result_name(const rundel_result_t result);
/* Integrity confidence: high, medium, low or none */
const char *rundel_confidence(const rundel_entry_t *entry);
/* bit: 0 .. RUNDEL_W_NBR-1 */
const char *rundel_warning_code(const unsigned int bit);
const char *rundel_warning_text(const unsigned int bit);

#ifdef __cplusplus
} /* closing brace for extern "C" */
#endif
#endif
