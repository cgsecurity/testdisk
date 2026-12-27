/*

    File: rundeln.c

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
#include <stdarg.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#include "types.h"
#include "common.h"
#include "intrf.h"
#ifdef HAVE_NCURSES
#include "intrfn.h"
#include "askloc.h"
#include "dir.h"
#endif
#include "hdaccess.h"
#if defined(__CYGWIN__) || defined(__MINGW32__)
#include "win32.h"
#endif
#include "log.h"
#include "log_part.h"
#include "rundel.h"
#include "rundel_dst.h"
#include "rundel_report.h"
#include "rundeln.h"

#ifdef HAVE_SIGACTION
extern int need_to_stop;
#endif

static char cli_message[5120];
static int cli_status=0;

const char *recursive_undelete_cli_result(int *exit_status)
{
  *exit_status=cli_status;
  return (cli_message[0]=='\0' ? NULL : cli_message);
}

static void set_cli_result(const int status, const char *format, ...) __attribute__ ((format (printf, 2, 3)));
static void set_cli_result(const int status, const char *format, ...)
{
  va_list ap;
  va_start(ap, format);
  vsnprintf(cli_message, sizeof(cli_message), format, ap);
  va_end(ap);
  cli_status=status;
  log_info("%s\n", cli_message);
}

/* SIGINT, SIGHUP or SIGTERM */
static int is_signaled(void)
{
#ifdef HAVE_SIGACTION
  return need_to_stop;
#else
  return 0;
#endif
}

/* The disk may have been opened in read-write mode by the other functions of TestDisk.
 * Always use another file descriptor, opened in read-only mode. */
static disk_t *open_read_only(const disk_t *disk, const int verbose)
{
  disk_t *ro;
#if defined(__CYGWIN__) || defined(__MINGW32__)
  if(strncmp(disk->device, "\\\\.\\", 4)==0)
    ro=file_test_availability_win32(disk->device, verbose, TESTDISK_O_RDONLY);
  else
#endif
    ro=file_test_availability(disk->device, verbose, TESTDISK_O_RDONLY);
  if(ro==NULL)
  {
    log_error("rundel: can't open %s in read-only mode\n", disk->device);
    return NULL;
  }
  if((ro->access_mode & TESTDISK_O_RDWR)!=0 || ro->disk_real_size!=disk->disk_real_size)
  {
    log_error("rundel: %s isn't in read-only mode or has changed\n", disk->device);
    ro->clean(ro);
    return NULL;
  }
  return ro;
}

static const char *error_message(const rundel_result_t result)
{
  switch(result)
  {
    case RUNDEL_ERR_IO:
      return "The filesystem can't be read.";
    case RUNDEL_ERR_UNSUPPORTED:
      return "This filesystem isn't supported, recursive undelete only works with FAT16.";
    case RUNDEL_ERR_INVALID:
      return "The FAT boot sector is invalid.";
    case RUNDEL_ERR_NOSPACE:
      return "There is not enough space on the destination.";
    case RUNDEL_ERR_DST:
      return "Can't write to the destination.";
    default:
      return "";
  }
}

/* ------------------------------------------------------------------ */
/* Command line */

static int cli_progress(void *user, const rundel_phase_t phase, const rundel_stats_t *stats, const char *path)
{
  (void)user;
  (void)phase;
  (void)stats;
  (void)path;
  return is_signaled();
}

static void recursive_undelete_cli(disk_t *disk, const partition_t *partition, char **current_cmd)
{
  char extensions[512];
  const char *dst=NULL;
  int preview=0;
  int unverified_dst=0;
  int do_continue;
  rundel_t *ru;
  rundel_result_t res;
  extensions[0]='\0';
  do
  {
    do_continue=1;
    skip_comma_in_command(current_cmd);
    if(check_command(current_cmd, "preview", 7)==0)
      preview=1;
    else if(check_command(current_cmd, "unverifieddest", 14)==0)
      unverified_dst=1;
    else if(check_command(current_cmd, "ext=", 4)==0)
    {
      const size_t len=strcspn(*current_cmd, ",");
      if(len==0 || len>=sizeof(extensions))
      {
	set_cli_result(2, "Recursive undelete: invalid list of extensions");
	*current_cmd+=strlen(*current_cmd);
	return;
      }
      memcpy(extensions, *current_cmd, len);
      extensions[len]='\0';
      *current_cmd+=len;
    }
    else if(check_command(current_cmd, "dest=", 5)==0)
    { /* The path may contain a comma */
      dst=*current_cmd;
      *current_cmd+=strlen(*current_cmd);
      do_continue=0;
    }
    else
      do_continue=0;
  } while(do_continue!=0);
  if((*current_cmd)[0]!='\0')
  {
    set_cli_result(2, "Recursive undelete: syntax error in command line: %.200s", *current_cmd);
    *current_cmd+=strlen(*current_cmd);
    return;
  }
  if(dst==NULL || dst[0]=='\0')
  {
    set_cli_result(2, "Recursive undelete: no destination, use dest=directory");
    return;
  }
  /* Check it before a scan that may be long */
  switch(rundel_dst_check(disk->device, dst))
  {
    case RUNDEL_DST_OK:
      break;
    case RUNDEL_DST_SAME:
      set_cli_result(2, "Recursive undelete: %.4000s is stored on the source, choose another destination", dst);
      return;
    case RUNDEL_DST_ERROR:
      set_cli_result(2, "Recursive undelete: %.4000s isn't an existing directory", dst);
      return;
    case RUNDEL_DST_UNKNOWN:
      if(unverified_dst!=0)
	break;
      set_cli_result(2, "Recursive undelete: can't check that %.4000s isn't stored on the source.\n"
	  "Add unverifieddest before dest= if you are sure", dst);
      return;
  }
  ru=rundel_new(disk, partition, &cli_progress, NULL);
  res=rundel_scan(ru);
  if(res<0)
  {
    set_cli_result(1, "Recursive undelete: %s", error_message(res));
    rundel_free(ru);
    return;
  }
  rundel_select(ru, extensions);
  res=rundel_open_session(ru, dst);
  if(res!=RUNDEL_OK)
  {
    set_cli_result(1, "Recursive undelete: %s", error_message(res));
    rundel_free(ru);
    return;
  }
  if(preview==0)
    rundel_recover(ru);
  {
    const int report_error=rundel_report(ru);
    unsigned int nbr[RUNDEL_ST_NBR];
    char unverified[64]="";
    rundel_count(ru, nbr);
    if(preview==0)
      snprintf(unverified, sizeof(unverified), " (%u not verified)", rundel_count_unverified(ru));
    set_cli_result((ru->result==RUNDEL_OK && report_error==0 ? 0 : 1),
	"Recursive undelete %s: %s%s\n"
	"%u deleted files found, %u %s%s, %u partial, %u failed, %u unrecoverable, %u duplicate, %u not processed\n"
	"%s: %.4000s",
	(preview!=0 ? "preview" : "recovery"), rundel_result_name(ru->result),
	(report_error!=0 ? ", the report can't be written" : ""),
	ru->stats.found, nbr[RUNDEL_ST_RECOVERED], (preview!=0 ? "recoverable" : "recovered"), unverified, nbr[RUNDEL_ST_PARTIAL], nbr[RUNDEL_ST_FAILED],
	nbr[RUNDEL_ST_UNRECOVERABLE], nbr[RUNDEL_ST_DUPLICATE], nbr[RUNDEL_ST_PENDING],
	(preview!=0 ? "Report" : "Files and report"), ru->session_dir);
  }
  rundel_free(ru);
}

/* ------------------------------------------------------------------ */
/* ncurses interface */
#ifdef HAVE_NCURSES

typedef struct
{
  WINDOW *window;
  time_t last;
} progress_t;

/* Print a line that never wraps */
static void print_line(WINDOW *window, const int y, const int x, const char *format, ...) __attribute__ ((format (printf, 4, 5)));
static void print_line(WINDOW *window, const int y, const int x, const char *format, ...)
{
  char buffer[4096];
  va_list ap;
  va_start(ap, format);
  vsnprintf(buffer, sizeof(buffer), format, ap);
  va_end(ap);
  wmove(window, y, 0);
  wclrtoeol(window);
  if(COLS > x + 1)
    mvwaddnstr(window, y, x, buffer, COLS - x - 1);
}

static void print_stop_button(WINDOW *window)
{
  wmove(window, LINES-2, 0);
  wclrtoeol(window);
  wattrset(window, A_REVERSE);
  waddstr(window, "  Stop  ");
  wattroff(window, A_REVERSE);
}

static int ui_progress(void *user, const rundel_phase_t phase, const rundel_stats_t *stats, const char *path)
{
  progress_t *progress=(progress_t *)user;
  WINDOW *window=progress->window;
  const time_t now=time(NULL);
  if(now!=progress->last)
  {
    progress->last=now;
    if(phase==RUNDEL_PHASE_SCAN)
    {
      print_line(window, 7, 0, "Searching deleted files, please wait...");
      print_line(window, 9, 0, "Directories   %10u", stats->dirs);
      print_line(window, 10, 0, "Deleted files %10u", stats->found);
      print_line(window, 12, 0, "%s", path);
    }
    else
    {
      const unsigned int percent=(stats->bytes_total==0 ? 100 :
	  (unsigned int)(stats->bytes_done * 100 / stats->bytes_total));
      print_line(window, 7, 0, "Recovering files, please wait... %3u%%", (percent>100 ? 100 : percent));
      print_line(window, 9, 0, "Files         %10u / %u", stats->done, stats->selected);
      print_line(window, 10, 0, "Data (MB)     %10llu / %llu",
	  (long long unsigned)(stats->bytes_done/1000/1000), (long long unsigned)(stats->bytes_total/1000/1000));
      print_line(window, 12, 0, "Recovered     %10u", stats->by_status[RUNDEL_ST_RECOVERED]);
      print_line(window, 13, 0, "Partial       %10u", stats->by_status[RUNDEL_ST_PARTIAL]);
      print_line(window, 14, 0, "Failed        %10u", stats->by_status[RUNDEL_ST_FAILED]);
      print_line(window, 15, 0, "Unrecoverable %10u", stats->by_status[RUNDEL_ST_UNRECOVERABLE]);
      print_line(window, 17, 0, "%s", path);
    }
    print_stop_button(window);
    wrefresh(window);
  }
  if(is_signaled())
    return 1;
  return (check_enter_key_or_s(window)==1);
}

static void print_header(WINDOW *window, const disk_t *disk, const partition_t *partition)
{
  werase(window);
  aff_copy(window);
  wmove(window, 3, 0);
  aff_part(window, AFF_PART_ORDER|AFF_PART_STATUS, disk, partition);
}

static void print_filesystem(WINDOW *window, const rundel_t *ru)
{
  print_line(window, 5, 0, "FAT16, label \"%s\", volume id %s, %u clusters of %u bytes",
      ru->volume_label, ru->volume_id, ru->no_of_cluster, ru->cluster_size);
}

static void wait_key(WINDOW *window)
{
  print_line(window, LINES-2, 0, "Press any key to continue");
  wrefresh(window);
  (void)wgetch(window);
}

static void print_message(WINDOW *window, const disk_t *disk, const partition_t *partition, const char *message, const char *path)
{
  log_info("rundel: %s %s\n", message, path);
  print_header(window, disk, partition);
  print_line(window, 7, 0, "%s", message);
  print_line(window, 8, 0, "%s", path);
  wait_key(window);
}

static char status_letter(const rundel_status_t status)
{
  switch(status)
  {
    case RUNDEL_ST_RECOVERED:		return 'R';
    case RUNDEL_ST_PARTIAL:		return 'P';
    case RUNDEL_ST_FAILED:		return 'F';
    case RUNDEL_ST_UNRECOVERABLE:	return 'U';
    case RUNDEL_ST_DUPLICATE:		return 'D';
    default:				return ' ';
  }
}

static void preview(WINDOW *window, const disk_t *disk, const partition_t *partition, const rundel_t *ru)
{
  const rundel_entry_t **files=(const rundel_entry_t **)MALLOC((ru->entries_nbr+1) * sizeof(*files));
  int nbr=0;
  int pos=0;
  int offset=0;
  unsigned int i;
  for(i=0; i<ru->entries_nbr; i++)
    if(ru->entries[i]->is_dir==0 && ru->entries[i]->selected!=0)
      files[nbr++]=ru->entries[i];
  while(1)
  {
    const int rows=(LINES > 16 ? LINES - 12 : 4);
    int row;
    int key;
    if(pos>=nbr)
      pos=nbr-1;
    if(pos<0)
      pos=0;
    if(pos<offset)
      offset=pos;
    if(pos>=offset+rows)
      offset=pos-rows+1;
    print_header(window, disk, partition);
    print_line(window, 4, 0, "R recoverable  P partial  U unrecoverable  D duplicate     %d/%d", (nbr==0 ? 0 : pos+1), nbr);
    for(row=0; row<rows && offset+row<nbr; row++)
    {
      const rundel_entry_t *entry=files[offset+row];
      char datestr[80];
      set_datestr(datestr, sizeof(datestr), entry->mtime);
      if(has_colors() && entry->forecast!=RUNDEL_ST_RECOVERED)
	wbkgdset(window, ' ' | COLOR_PAIR(1));
      if(offset+row==pos)
	wattrset(window, A_REVERSE);
      print_line(window, 5+row, 0, "%c %10llu %s %s", status_letter(entry->forecast),
	  (long long unsigned)entry->size, datestr, entry->path);
      if(offset+row==pos)
	wattroff(window, A_REVERSE);
      if(has_colors())
	wbkgdset(window, ' ' | COLOR_PAIR(0));
    }
    if(nbr>0)
    { /* Details about the current file */
      const rundel_entry_t *entry=files[pos];
      int line=6+rows;
      unsigned int j;
      print_line(window, line++, 0, "%s", entry->path);
      for(j=0; j<RUNDEL_W_NBR && line<LINES-2; j++)
	if((entry->warnings & (1u<<j))!=0)
	  print_line(window, line++, 0, "- %s", rundel_warning_text(j));
      if(entry->related!=NULL && line<LINES-2)
	print_line(window, line, 0, "  see also %s", entry->related);
    }
    print_line(window, LINES-1, 0, "Use Up, Down, PgUp and PgDown to browse the list, 'q' to quit");
    wrefresh(window);
    key=wgetch(window);
    switch(key)
    {
      case KEY_UP:
      case '8':
	pos--;
	break;
      case KEY_DOWN:
      case '2':
	pos++;
	break;
      case KEY_PPAGE:
	pos-=rows;
	break;
      case KEY_NPAGE:
	pos+=rows;
	break;
      case KEY_HOME:
	pos=0;
	break;
      case KEY_END:
	pos=nbr-1;
	break;
      case 'q':
      case 'Q':
      case key_ESC:
      case KEY_LEFT:
      case '4':
	free(files);
	return;
      default:
	if(is_signaled())
	{
	  free(files);
	  return;
	}
	break;
    }
  }
}

/* Return 1 if a session directory has been created in the directory choosen by the user */
static int ask_destination(WINDOW *window, const disk_t *disk, const partition_t *partition, rundel_t *ru)
{
  while(1)
  {
    char dst[4096];
    rundel_dst_t check;
    dst[0]='\0';
    ask_location(dst, sizeof(dst),
	"Please select a destination to save the recovered files to.\n"
	"It must not be on the disk where the files were stored. A new directory will be created.", "");
    if(dst[0]=='\0')
      return 0;
    check=rundel_dst_check(ru->disk->device, dst);
    if(check==RUNDEL_DST_SAME)
    {
      print_message(window, disk, partition, "This directory is stored on the source, please choose another one.", dst);
      continue;
    }
    if(check==RUNDEL_DST_UNKNOWN &&
	ask_confirmation("Can't check where this directory is stored. Writing to the source disk would destroy the data to recover. Are you sure that it is on another disk (Y/N) ?")==0)
      continue;
    {
      const rundel_result_t res=rundel_open_session(ru, dst);
      if(res==RUNDEL_OK)
	return 1;
      print_message(window, disk, partition, error_message(res), dst);
    }
  }
}

static void print_result(WINDOW *window, const disk_t *disk, const partition_t *partition, const rundel_t *ru, const int report_error)
{
  unsigned int nbr[RUNDEL_ST_NBR];
  int line=5;
  rundel_count(ru, nbr);
  print_header(window, disk, partition);
  if(ru->result==RUNDEL_OK)
    print_line(window, line++, 0, "Recovery completed.");
  else if(ru->result==RUNDEL_STOPPED)
    print_line(window, line++, 0, "Recovery stopped, files already recovered have been kept.");
  else
    print_line(window, line++, 0, "Recovery stopped: %s", error_message(ru->result));
  line++;
  print_line(window, line++, 0, "Recovered     %10u  content can't be verified for %u of them",
      nbr[RUNDEL_ST_RECOVERED], rundel_count_unverified(ru));
  print_line(window, line++, 0, "Partial       %10u  data missing or doubtful, see the partial directory", nbr[RUNDEL_ST_PARTIAL]);
  print_line(window, line++, 0, "Failed        %10u", nbr[RUNDEL_ST_FAILED]);
  print_line(window, line++, 0, "Unrecoverable %10u", nbr[RUNDEL_ST_UNRECOVERABLE]);
  print_line(window, line++, 0, "Duplicate     %10u", nbr[RUNDEL_ST_DUPLICATE]);
  print_line(window, line++, 0, "Not processed %10u", nbr[RUNDEL_ST_PENDING]);
  line++;
  print_line(window, line++, 0, "%s", ru->session_dir);
  if(report_error==0)
    print_line(window, line++, 0, "Details about each file are available in report.txt and report.json.");
  else
    print_line(window, line++, 0, "Warning: the report can't be written.");
  print_line(window, line, 0, "Always check the content of the recovered files.");
  wait_key(window);
}

static void recursive_undelete_ncurses(disk_t *disk, const partition_t *partition)
{
  static const struct MenuItem menu_items[]=
  {
    {'a', "Recover", "Recover all the selected files"},
    {'e', "Extensions", "Only select some file extensions"},
    {'p', "Preview", "List the selected files"},
    {'q', "Quit", "Return to the previous menu"},
    {0, NULL, NULL}
  };
  WINDOW *window=newwin(LINES, COLS, 0, 0);	/* full screen */
  progress_t progress;
  rundel_t *ru;
  rundel_result_t res;
  unsigned int menu=0;
  int quit=0;
  progress.window=window;
  progress.last=0;
  print_header(window, disk, partition);
  ru=rundel_new(disk, partition, &ui_progress, &progress);
  if(ru->result==RUNDEL_OK)
    print_filesystem(window, ru);
  res=rundel_scan(ru);
  if(res<0)
  {
    print_message(window, disk, partition, error_message(res), "");
    quit=1;
  }
  else if(res==RUNDEL_STOPPED)
    quit=1;
  while(quit==0)
  {
    unsigned int nbr[RUNDEL_ST_NBR];
    int command;
    rundel_count(ru, nbr);
    print_header(window, disk, partition);
    print_filesystem(window, ru);
    print_line(window, 7, 0, "Directories   %10u", ru->stats.dirs);
    print_line(window, 8, 0, "Deleted files %10u", ru->stats.found);
    print_line(window, 9, 0, "Selected      %10u  %llu MB", ru->stats.selected,
	(long long unsigned)(ru->stats.bytes_total/1000/1000));
    print_line(window, 11, 0, "Forecast for the selected files:");
    print_line(window, 12, 0, "Recoverable   %10u", nbr[RUNDEL_ST_RECOVERED]);
    print_line(window, 13, 0, "Partial       %10u", nbr[RUNDEL_ST_PARTIAL]);
    print_line(window, 14, 0, "Unrecoverable %10u", nbr[RUNDEL_ST_UNRECOVERABLE]);
    print_line(window, 15, 0, "Duplicate     %10u", nbr[RUNDEL_ST_DUPLICATE]);
    if(ru->stats.dirs_errors>0)
      print_line(window, 17, 0, "Warning: %u errors while listing the directories", ru->stats.dirs_errors);
    command=wmenuSelect_ext(window, LINES-1, LINES-2, 0, menu_items, 10,
	(ru->stats.selected>0 ? "aepq" : (ru->stats.found>0 ? "eq" : "q")),
	MENU_HORIZ | MENU_BUTTON, &menu, NULL);
    switch(command)
    {
      case 'e':
      case 'E':
	{
	  const char *extensions=ask_string_ncurses("Extensions, ie jpg,mp4 (empty=all) ? ");
	  if(rundel_select(ru, extensions)==0)
	  {
	    print_message(window, disk, partition, "No deleted file has this extension.", "");
	    rundel_select(ru, NULL);
	  }
	}
	break;
      case 'p':
      case 'P':
	preview(window, disk, partition, ru);
	break;
      case 'a':
      case 'A':
	if(ask_destination(window, disk, partition, ru)!=0)
	{
	  int report_error;
	  print_header(window, disk, partition);
	  print_filesystem(window, ru);
	  progress.last=0;
	  rundel_recover(ru);
	  report_error=rundel_report(ru);
	  print_result(window, disk, partition, ru, report_error);
	  quit=1;
	}
	break;
      case 'q':
      case 'Q':
      case key_ESC:
	quit=1;
	break;
    }
    if(is_signaled())
      quit=1;
  }
  rundel_free(ru);
  delwin(window);
  (void) clearok(stdscr, TRUE);
#ifdef HAVE_TOUCHWIN
  touchwin(stdscr);
#endif
  wrefresh(stdscr);
}
#endif

void recursive_undelete_part(const disk_t *disk, const partition_t *partition, const int verbose, char **current_cmd)
{
  disk_t *ro=open_read_only(disk, verbose);
  log_info("\nRecursive undelete\n");
  log_partition(disk, partition);
  if(*current_cmd!=NULL)
  {
    if(ro==NULL)
    {
      set_cli_result(1, "Recursive undelete: can't open the source in read-only mode");
      *current_cmd+=strlen(*current_cmd);
      return;
    }
    recursive_undelete_cli(ro, partition, current_cmd);
  }
#ifdef HAVE_NCURSES
  else if(ro==NULL)
  {
    WINDOW *window=newwin(LINES, COLS, 0, 0);
    print_message(window, disk, partition, "Can't open the source in read-only mode.", disk->device);
    delwin(window);
    (void) clearok(stdscr, TRUE);
#ifdef HAVE_TOUCHWIN
    touchwin(stdscr);
#endif
    return;
  }
  else
    recursive_undelete_ncurses(ro, partition);
#endif
  if(ro!=NULL)
    ro->clean(ro);
}
