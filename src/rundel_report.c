/*

    File: rundel_report.c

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
#include <errno.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef __MINGW32__
#include <io.h>
#endif
#include "types.h"
#include "common.h"
#include "fat_common.h"
#include "log.h"
#include "rundel.h"
#include "rundel_report.h"

static FILE *create_report(const rundel_t *ru, const char *name)
{
  char *filename=(char *)MALLOC(strlen(ru->session_dir) + 1 + strlen(name) + 1);
  FILE *f=NULL;
  int fd;
  sprintf(filename, "%s/%s", ru->session_dir, name);
  fd=open(filename, O_CREAT|O_EXCL|O_WRONLY, 0644);
  if(fd>=0)
    f=fdopen(fd, "w");
  if(f==NULL)
    log_error("rundel: can't create %s: %s\n", filename, strerror(errno));
  free(filename);
  return f;
}

static int close_report(FILE *f)
{
  const int error=ferror(f);
  return (fclose(f)!=0 || error!=0 ? -1 : 0);
}

static void format_time(char *buffer, const size_t size, const time_t value)
{
  const struct tm *tm_p=(value==0 ? NULL : localtime(&value));
  if(tm_p==NULL || strftime(buffer, size, "%Y-%m-%d %H:%M:%S", tm_p)==0)
    buffer[0]='\0';
}

static void format_attr(char *buffer, const unsigned int attr)
{
  buffer[0]=((attr & ATTR_RO)!=0 ? 'R' : '-');
  buffer[1]=((attr & ATTR_HIDDEN)!=0 ? 'H' : '-');
  buffer[2]=((attr & ATTR_SYS)!=0 ? 'S' : '-');
  buffer[3]=((attr & ATTR_ARCH)!=0 ? 'A' : '-');
  buffer[4]='\0';
}

/* Length of a valid UTF-8 sequence, 0 if invalid */
static unsigned int utf8_len(const unsigned char *p)
{
  unsigned int len;
  unsigned int i;
  if(p[0]<0x80)
    return 1;
  if(p[0]>=0xc2 && p[0]<=0xdf)
    len=2;
  else if(p[0]>=0xe0 && p[0]<=0xef)
    len=3;
  else if(p[0]>=0xf0 && p[0]<=0xf4)
    len=4;
  else
    return 0;
  for(i=1; i<len; i++)
    if((p[i] & 0xc0)!=0x80)
      return 0;
  if((p[0]==0xe0 && p[1]<0xa0) || (p[0]==0xed && p[1]>=0xa0) ||
      (p[0]==0xf0 && p[1]<0x90) || (p[0]==0xf4 && p[1]>=0x90))
    return 0;
  return len;
}

/* The output is always valid JSON: bytes that aren't UTF-8 are considered as latin1 */
static void json_string(FILE *f, const char *value)
{
  const unsigned char *p=(const unsigned char *)value;
  if(value==NULL)
  {
    fputs("null", f);
    return;
  }
  putc('"', f);
  while(*p!='\0')
  {
    const unsigned int len=utf8_len(p);
    if(*p=='"' || *p=='\\')
    {
      putc('\\', f);
      putc(*p++, f);
    }
    else if(*p<0x20 || *p==0x7f || len==0)
      fprintf(f, "\\u%04x", *p++);
    else
    {
      fwrite(p, 1, len, f);
      p+=len;
    }
  }
  putc('"', f);
}

static void json_time(FILE *f, const time_t value)
{
  char buffer[64];
  format_time(buffer, sizeof(buffer), value);
  json_string(f, (buffer[0]=='\0' ? NULL : buffer));
}

/* Nothing is recovered in preview mode, don't pretend otherwise */
static const char *entry_status_name(const rundel_t *ru, const rundel_status_t status)
{
  if(ru->time_recover==0 && status==RUNDEL_ST_RECOVERED)
    return "recoverable";
  if(ru->time_recover==0 && status==RUNDEL_ST_PARTIAL)
    return "partially_recoverable";
  return rundel_status_name(status);
}

/* In preview mode, use the forecast */
static rundel_status_t entry_status(const rundel_t *ru, const rundel_entry_t *entry)
{
  if(entry->is_dir==0 && ru->time_recover==0)
    return (entry->selected!=0 ? entry->forecast : RUNDEL_ST_PENDING);
  return entry->status;
}

static void count_dirs(const rundel_t *ru, unsigned int *nbr)
{
  unsigned int i;
  *nbr=0;
  for(i=0; i<ru->entries_nbr; i++)
    if(ru->entries[i]->is_dir)
      (*nbr)++;
}

static int report_json(const rundel_t *ru)
{
  FILE *f=create_report(ru, "report.json");
  unsigned int nbr[RUNDEL_ST_NBR];
  unsigned int dirs;
  unsigned int i;
  if(f==NULL)
    return -1;
  rundel_count(ru, nbr);
  count_dirs(ru, &dirs);
  fprintf(f, "{\n  \"tool\": \"TestDisk %s - Recursive Undelete\",\n  \"format_version\": 1,\n", VERSION);
  fprintf(f, "  \"mode\": \"%s\",\n  \"result\": \"%s\",\n",
      (ru->time_recover==0 ? "preview" : "recovery"), rundel_result_name(ru->result));
  fputs("  \"source\": {\n    \"path\": ", f);
  json_string(f, ru->disk->device);
  fputs(",\n    \"model\": ", f);
  json_string(f, ru->disk->model);
  fputs(",\n    \"serial\": ", f);
  json_string(f, ru->disk->serial_no);
  fprintf(f, ",\n    \"size\": %llu,\n    \"partition_offset\": %llu,\n    \"opened_read_only\": %s\n  },\n",
      (long long unsigned)ru->disk->disk_real_size, (long long unsigned)ru->part_offset,
      ((ru->disk->access_mode & TESTDISK_O_RDWR)==0 ? "true" : "false"));
  fputs("  \"filesystem\": {\n    \"type\": \"FAT16\",\n    \"label\": ", f);
  json_string(f, ru->volume_label);
  fputs(",\n    \"volume_id\": ", f);
  json_string(f, ru->volume_id);
  fprintf(f, ",\n    \"cluster_size\": %u,\n    \"clusters\": %u,\n    \"fat_mismatch_clusters\": %u\n  },\n",
      ru->cluster_size, ru->no_of_cluster, ru->fat_mismatch);
  fputs("  \"start_time\": ", f);
  json_time(f, ru->time_start);
  fputs(",\n  \"end_time\": ", f);
  json_time(f, ru->time_end);
  fprintf(f, ",\n  \"destination_verified\": %s,\n", (ru->dst_unverified==0 ? "true" : "false"));
  fprintf(f, "  \"summary\": {\n    \"directories_traversed\": %u,\n    \"deleted_directories_found\": %u,\n"
      "    \"deleted_directories_traversed\": %u,\n    \"deleted_directories_lost\": %u,\n    \"directory_errors\": %u,\n",
      ru->stats.dirs, dirs, ru->stats.dirs_deleted, ru->stats.dirs_deleted_lost, ru->stats.dirs_errors);
  fprintf(f, "    \"existing_files\": %u,\n    \"deleted_files_found\": %u,\n    \"unusable_entries_ignored\": %u,\n    \"selected\": %u,\n",
      ru->stats.files_live, ru->stats.found, ru->stats.ignored, ru->stats.selected);
  fprintf(f, "    \"%s\": %u,\n    \"recovered_not_verified\": %u,\n    \"%s\": %u,\n    \"failed\": %u,\n    \"unrecoverable\": %u,\n    \"duplicate\": %u,\n    \"not_processed\": %u\n  },\n",
      entry_status_name(ru, RUNDEL_ST_RECOVERED), nbr[RUNDEL_ST_RECOVERED], rundel_count_unverified(ru),
      entry_status_name(ru, RUNDEL_ST_PARTIAL), nbr[RUNDEL_ST_PARTIAL], nbr[RUNDEL_ST_FAILED],
      nbr[RUNDEL_ST_UNRECOVERABLE], nbr[RUNDEL_ST_DUPLICATE], nbr[RUNDEL_ST_PENDING]);
  fputs("  \"entries\": [", f);
  for(i=0; i<ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=ru->entries[i];
    char attr[8];
    unsigned int j;
    int first=1;
    format_attr(attr, entry->attr);
    fprintf(f, "%s\n    {\"id\": %u, \"type\": \"%s\", \"status\": \"%s\", \"confidence\": \"%s\", \"original_path\": ",
	(i==0 ? "" : ","), entry->id, (entry->is_dir ? "directory" : "file"),
	entry_status_name(ru, entry_status(ru, entry)), rundel_confidence(entry));
    json_string(f, entry->path);
    fputs(", \"recovered_path\": ", f);
    json_string(f, entry->output);
    fprintf(f, ", \"selected\": %s, \"size\": %llu, \"written_size\": %llu, \"missing_size\": %llu",
	(entry->selected!=0 ? "true" : "false"), (long long unsigned)entry->size,
	(long long unsigned)entry->written_size, (long long unsigned)entry->missing_size);
    fputs(", \"modified\": ", f);
    json_time(f, entry->mtime);
    fputs(", \"created\": ", f);
    json_time(f, entry->ctime);
    fprintf(f, ", \"attributes\": \"%s\", \"start_cluster\": %u, \"entry_offset\": %llu, \"in_deleted_directory\": %s",
	attr, entry->cluster, (long long unsigned)entry->entry_offset, (entry->deleted_parent!=0 ? "true" : "false"));
    fprintf(f, ", \"method\": \"%s\", \"content_check\": \"%s\", \"related_path\": ",
	rundel_method_name(entry->method), rundel_check_name(entry->check));
    json_string(f, entry->related);
    /* [start cluster, number of clusters], start cluster is 0 if data isn't available */
    fputs(", \"extents\": [", f);
    for(j=0; j<entry->extents_nbr; j++)
      fprintf(f, "%s[%u, %u]", (j==0 ? "" : ", "), entry->extents[j].start, entry->extents[j].nbr);
    fputs("], \"warnings\": [", f);
    for(j=0; j<RUNDEL_W_NBR; j++)
    {
      if((entry->warnings & (1u<<j))!=0)
      {
	fprintf(f, "%s\"%s\"", (first!=0 ? "" : ", "), rundel_warning_code(j));
	first=0;
      }
    }
    fputs("]}", f);
  }
  fputs("\n  ]\n}\n", f);
  return close_report(f);
}

static void txt_entries(const rundel_t *ru, FILE *f, const rundel_status_t status, const char *title)
{
  unsigned int i;
  int first=1;
  for(i=0; i<ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=ru->entries[i];
    char date[64];
    unsigned int j;
    if(entry->is_dir || entry_status(ru, entry)!=status)
      continue;
    if(first!=0)
      fprintf(f, "\n%s\n", title);
    first=0;
    format_time(date, sizeof(date), entry->mtime);
    fprintf(f, "\n%s\n", entry->path);
    fprintf(f, "  size %llu, modified %s, confidence %s\n", (long long unsigned)entry->size,
	(date[0]=='\0' ? "unknown" : date), rundel_confidence(entry));
    if(entry->output!=NULL)
      fprintf(f, "  saved as %s\n", entry->output);
    if(entry->missing_size>0)
      fprintf(f, "  %llu bytes missing\n", (long long unsigned)entry->missing_size);
    if(entry->check!=RUNDEL_CHECK_NONE)
      fprintf(f, "  content check: %s\n", rundel_check_name(entry->check));
    for(j=0; j<RUNDEL_W_NBR; j++)
      if((entry->warnings & (1u<<j))!=0)
	fprintf(f, "  - %s\n", rundel_warning_text(j));
    if(entry->related!=NULL)
      fprintf(f, "  see also %s\n", entry->related);
  }
}

static int report_txt(const rundel_t *ru)
{
  FILE *f=create_report(ru, "report.txt");
  unsigned int nbr[RUNDEL_ST_NBR];
  unsigned int dirs;
  unsigned int i;
  int first=1;
  char date[64];
  if(f==NULL)
    return -1;
  rundel_count(ru, nbr);
  count_dirs(ru, &dirs);
  fprintf(f, "TestDisk %s - Recursive Undelete %s\n\n", VERSION, (ru->time_recover==0 ? "preview" : "report"));
  fprintf(f, "Source:      %s\n", ru->disk->device);
  if(ru->disk->model!=NULL)
    fprintf(f, "Model:       %s\n", ru->disk->model);
  fprintf(f, "Size:        %llu bytes, partition at offset %llu\n",
      (long long unsigned)ru->disk->disk_real_size, (long long unsigned)ru->part_offset);
  fprintf(f, "Filesystem:  FAT16, label \"%s\", volume id %s, %u clusters of %u bytes\n",
      ru->volume_label, ru->volume_id, ru->no_of_cluster, ru->cluster_size);
  format_time(date, sizeof(date), ru->time_start);
  fprintf(f, "Start:       %s\n", date);
  format_time(date, sizeof(date), ru->time_end);
  fprintf(f, "End:         %s\n", date);
  fprintf(f, "Result:      %s\n", rundel_result_name(ru->result));
  if(ru->fat_mismatch>0)
    fprintf(f, "Warning:     the two FATs are different for %u clusters\n", ru->fat_mismatch);
  if(ru->stats.dirs_errors>0)
    fprintf(f, "Warning:     %u errors while listing the directories\n", ru->stats.dirs_errors);
  if(ru->dst_unverified!=0)
    fputs("Warning:     couldn't check that the destination isn't stored on the source\n", f);
  fprintf(f, "\nDirectories traversed:       %u\n", ru->stats.dirs);
  fprintf(f, "Deleted directories:         %u (%u lost)\n", dirs, ru->stats.dirs_deleted_lost);
  fprintf(f, "Deleted files found:         %u\n", ru->stats.found);
  fprintf(f, "Unusable entries ignored:    %u\n", ru->stats.ignored);
  fprintf(f, "Files selected:              %u\n\n", ru->stats.selected);
  if(ru->time_recover==0)
  {
    fputs("Preview: nothing has been recovered, this is only a forecast.\n", f);
    fprintf(f, "Recoverable:                 %u\n", nbr[RUNDEL_ST_RECOVERED]);
    fprintf(f, "Partially recoverable:       %u\n", nbr[RUNDEL_ST_PARTIAL]);
  }
  else
  {
    fprintf(f, "Recovered:                   %u (%u with a content that can't be verified)\n",
	nbr[RUNDEL_ST_RECOVERED], rundel_count_unverified(ru));
    fprintf(f, "Partial:                     %u\n", nbr[RUNDEL_ST_PARTIAL]);
  }
  fprintf(f, "Failed:                      %u\n", nbr[RUNDEL_ST_FAILED]);
  fprintf(f, "Unrecoverable:               %u\n", nbr[RUNDEL_ST_UNRECOVERABLE]);
  fprintf(f, "Duplicate entries:           %u\n", nbr[RUNDEL_ST_DUPLICATE]);
  fprintf(f, "Not processed:               %u\n", nbr[RUNDEL_ST_PENDING]);
  fputs("\n\"Recovered\" means that no problem has been detected. When a file is deleted, FAT loses\n"
      "the list of its clusters: always check the files, above all if confidence isn't high.\n"
      "In particular, a file overwritten by another file that has been deleted too can't always\n"
      "be detected.\n", f);
  txt_entries(ru, f, RUNDEL_ST_RECOVERED, (ru->time_recover==0 ? "=== Recoverable ===" : "=== Recovered ==="));
  txt_entries(ru, f, RUNDEL_ST_PARTIAL, "=== Partial: some data is missing or may come from another file ===");
  txt_entries(ru, f, RUNDEL_ST_FAILED, "=== Failed ===");
  txt_entries(ru, f, RUNDEL_ST_UNRECOVERABLE, "=== Unrecoverable: nothing has been written ===");
  txt_entries(ru, f, RUNDEL_ST_DUPLICATE, "=== Duplicate entries ===");
  txt_entries(ru, f, RUNDEL_ST_PENDING, "=== Not processed ===");
  for(i=0; i<ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=ru->entries[i];
    unsigned int j;
    if(entry->is_dir==0 || (entry->status==RUNDEL_ST_RECOVERED &&
	  (entry->warnings & ~(unsigned int)RUNDEL_W_BAD_DATE)==0))
      continue;
    if(first!=0)
      fputs("\n=== Deleted directories with problems ===\n", f);
    first=0;
    fprintf(f, "\n%s\n", entry->path);
    for(j=0; j<RUNDEL_W_NBR; j++)
      if((entry->warnings & (1u<<j))!=0)
	fprintf(f, "  - %s\n", rundel_warning_text(j));
    if(entry->related!=NULL)
      fprintf(f, "  see also %s\n", entry->related);
  }
  return close_report(f);
}

int rundel_report(const rundel_t *ru)
{
  int res;
  if(ru->session_dir==NULL)
    return -1;
  res=report_txt(ru);
  if(report_json(ru)<0)
    res=-1;
  if(res<0)
    log_error("rundel: failed to write the report\n");
  return res;
}
