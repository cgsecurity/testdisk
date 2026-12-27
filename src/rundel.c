/*

    File: rundel.c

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
#ifdef HAVE_STRINGS_H
#include <strings.h>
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
#include "list.h"
#include "fat.h"
#include "fat_common.h"
#include "dir.h"
#include "fat_dir.h"
#include "log.h"
#include "setdate.h"
#include "rundel.h"
#include "rundel_chk.h"
#include "rundel_dst.h"

#ifndef O_BINARY
#define O_BINARY 0
#endif

#define DIR_ENTRY_SIZE		32
#define DIR_ENTRIES_MAX		65536
#define COPY_BUFFER_SIZE	(1024*1024)
#define PATH_LEN_MAX		3000
#define COMPONENT_LEN_MAX	240
#define COLLISION_MAX		100000
#define TMP_FILENAME		".recovering.tmp"

/* Evidence that some data may be wrong */
#define WARN_PARTIAL	(RUNDEL_W_CLUSTERS_REUSED|RUNDEL_W_CONFLICT|RUNDEL_W_TRUNCATED|\
    RUNDEL_W_READ_ERROR|RUNDEL_W_FAT_MISMATCH|RUNDEL_W_CONTENT_MISMATCH|RUNDEL_W_BLANK|RUNDEL_W_OWNER_UNKNOWN)
/* Set by rundel_recover() */
#define WARN_RUNTIME	(RUNDEL_W_READ_ERROR|RUNDEL_W_CONTENT_MISMATCH|RUNDEL_W_BLANK|RUNDEL_W_WRITE_ERROR)

/* Existing file or directory */
typedef struct
{
  char *path;
  unsigned int cluster;
  uint64_t size;
  time_t mtime;
  time_t last;		/* Most recent timestamp */
} live_t;

typedef struct
{
  char *path;
  unsigned int cluster;	/* 0: root directory */
  unsigned int parent;
  int deleted;
  int deferred;
  int traversed;
  time_t mtime;
  time_t atime;
  rundel_entry_t *entry;
} dirnode_t;

struct rundel_private
{
  unsigned int *fat;
  unsigned char *fat_diff;
  unsigned int *owner;		/* cluster => index+1 in live */
  unsigned char *dir_known;	/* clusters of the traversed directories */
  live_t *live;
  unsigned int live_nbr;
  unsigned int live_max;
  dirnode_t **dirs;
  unsigned int dirs_nbr;
  unsigned int dirs_max;
  unsigned int entries_max;
  int forecast_done;
};

/* ------------------------------------------------------------------ */
/* Helpers */

static void *xrealloc(void *ptr, const size_t size)
{
  void *res=realloc(ptr, size);
  if(res==NULL)
  {
    log_critical("\nCan't allocate %lu bytes of memory.\n", (long unsigned)size);
    log_close();
    exit(EXIT_FAILURE);
  }
  return res;
}

static char *xstrdup(const char *src)
{
  const size_t len=strlen(src)+1;
  char *dst=(char *)MALLOC(len);
  memcpy(dst, src, len);
  return dst;
}

static int is_valid_cluster(const rundel_t *ru, const unsigned int cluster)
{
  return (cluster>=2 && cluster<=ru->no_of_cluster+1);
}

static uint64_t cluster2offset(const rundel_t *ru, const unsigned int cluster)
{
  return ru->data_offset + (uint64_t)(cluster-2) * ru->cluster_size;
}

static unsigned int size2clusters(const rundel_t *ru, const uint64_t size)
{
  return (unsigned int)((size + ru->cluster_size - 1) / ru->cluster_size);
}

/* Read data from the source. If there is an error, retry sector by sector.
 * Unreadable sectors are zero-filled, return the number of unreadable bytes */
static unsigned int read_source(const rundel_t *ru, unsigned char *buffer, const unsigned int size, const uint64_t offset)
{
  unsigned int pos;
  unsigned int bad=0;
  if((unsigned)ru->disk->pread(ru->disk, buffer, size, offset)==size)
    return 0;
  for(pos=0; pos<size; pos+=ru->sector_size)
  {
    const unsigned int len=(size-pos < ru->sector_size ? size-pos : ru->sector_size);
    if((unsigned)ru->disk->pread(ru->disk, buffer+pos, len, offset+pos)!=len)
    {
      memset(buffer+pos, 0, len);
      bad+=len;
    }
  }
  return bad;
}

/* Same as read_source() but unreadable sectors are replaced by entries that
 * will be ignored. A directory listing stops on a null entry. */
static unsigned int read_source_dir(const rundel_t *ru, unsigned char *buffer, const unsigned int size, const uint64_t offset)
{
  unsigned int pos;
  unsigned int bad=0;
  if((unsigned)ru->disk->pread(ru->disk, buffer, size, offset)==size)
    return 0;
  for(pos=0; pos<size; pos+=ru->sector_size)
  {
    if((unsigned)ru->disk->pread(ru->disk, buffer+pos, ru->sector_size, offset+pos)!=ru->sector_size)
    {
      unsigned int i;
      memset(buffer+pos, 0, ru->sector_size);
      for(i=0; i<ru->sector_size; i+=DIR_ENTRY_SIZE)
      {
	memset(buffer+pos+i, ' ', 11);
	buffer[pos+i]=DELETED_FLAG;
	buffer[pos+i+11]=ATTR_VOLUME;
      }
      bad+=ru->sector_size;
    }
  }
  return bad;
}

/* A name coming from the source is not trusted: it must stay a single path component */
static void sanitize_name(char *name)
{
  unsigned int i;
  for(i=0; name[i]!='\0'; i++)
  {
    const unsigned char car=(unsigned char)name[i];
    if(car<0x20 || car==0x7f || strchr("/\\:*?\"<>|", car)!=NULL)
      name[i]='_';
  }
  if(name[0]=='.' && (name[1]=='\0' || (name[1]=='.' && name[2]=='\0')))
    name[0]='_';
}

static char *path_append(const char *dir, const char *name)
{
  const size_t len_dir=strlen(dir);
  const size_t len=len_dir + 1 + (name[0]=='\0' ? 1 : strlen(name)) + 1;
  char *path=(char *)MALLOC(len);
  memcpy(path, dir, len_dir);
  path[len_dir]='/';
  strcpy(&path[len_dir+1], (name[0]=='\0' ? "_" : name));
  sanitize_name(&path[len_dir+1]);
  return path;
}

static int is_valid_dos_date(const unsigned int date)
{
  const unsigned int month=(date>>5)&0xf;
  return ((date&0x1f)!=0 && month>=1 && month<=12);
}

/* FAT stores the local time without any timezone. Unlike date_dos2unix(), take into
 * account the daylight saving time in effect at this date. */
static time_t dos2time(const unsigned int time_dos, const unsigned int date_dos)
{
  struct tm tm_dos;
  time_t res;
  if(!is_valid_dos_date(date_dos))
    return 0;
  memset(&tm_dos, 0, sizeof(tm_dos));
  tm_dos.tm_year=80 + (date_dos>>9);
  tm_dos.tm_mon=((date_dos>>5)&0xf) - 1;
  tm_dos.tm_mday=date_dos&0x1f;
  tm_dos.tm_hour=time_dos>>11;
  tm_dos.tm_min=(time_dos>>5)&0x3f;
  tm_dos.tm_sec=(time_dos&0x1f)*2;
  tm_dos.tm_isdst=-1;
  res=mktime(&tm_dos);
  return (res==(time_t)-1 ? 0 : res);
}

static int is_valid_raw_entry(const struct msdos_dir_entry *de)
{
  unsigned int i;
  if((de->attr & 0xc0)!=0)
    return 0;
  if(de->name[0]<0x20 && de->name[0]!=0x05)
    return 0;
  for(i=1; i<8; i++)
    if(de->name[i]<0x20)
      return 0;
  for(i=0; i<3; i++)
    if(de->ext[i]<0x20)
      return 0;
  if((de->attr & ATTR_DIR)!=0 && le32(de->size)!=0)
    return 0;
  return 1;
}

/* ------------------------------------------------------------------ */
/* Filesystem */

static rundel_result_t open_fat16(rundel_t *ru, const partition_t *partition)
{
  unsigned char *buffer=(unsigned char *)MALLOC(4096);
  const struct fat_boot_sector *fat_header=(const struct fat_boot_sector *)buffer;
  unsigned int reserved;
  unsigned int fat_length;
  unsigned int root_sectors;
  uint64_t sectors;
  uint64_t start_data;
  unsigned int i;
  ru->part_offset=partition->part_offset;
  if((unsigned)ru->disk->pread(ru->disk, buffer, 512, ru->part_offset)!=512)
  {
    free(buffer);
    return RUNDEL_ERR_IO;
  }
  ru->sector_size=fat_sector_size(fat_header);
  if(le16(fat_header->marker)!=0xAA55 ||
      (ru->sector_size!=512 && ru->sector_size!=1024 && ru->sector_size!=2048 && ru->sector_size!=4096) ||
      fat_header->sectors_per_cluster==0 ||
      (fat_header->sectors_per_cluster & (fat_header->sectors_per_cluster-1))!=0 ||
      (fat_header->fats!=1 && fat_header->fats!=2) ||
      le16(fat_header->reserved)==0)
  {
    free(buffer);
    return RUNDEL_ERR_INVALID;
  }
  reserved=le16(fat_header->reserved);
  fat_length=le16(fat_header->fat_length);
  if(fat_length==0 || get_dir_entries(fat_header)==0)
  { /* FAT32 */
    free(buffer);
    return RUNDEL_ERR_UNSUPPORTED;
  }
  ru->fats=fat_header->fats;
  ru->cluster_size=fat_header->sectors_per_cluster * ru->sector_size;
  sectors=(fat_sectors(fat_header)>0 ? fat_sectors(fat_header) : le32(fat_header->total_sect));
  root_sectors=(get_dir_entries(fat_header) * DIR_ENTRY_SIZE + ru->sector_size - 1) / ru->sector_size;
  start_data=(uint64_t)reserved + (uint64_t)ru->fats * fat_length + root_sectors;
  if(sectors <= start_data)
  {
    free(buffer);
    return RUNDEL_ERR_INVALID;
  }
  {
    const uint64_t no_of_cluster=(sectors - start_data) / fat_header->sectors_per_cluster;
    if(no_of_cluster < 4085 || no_of_cluster >= 65525)
    {
      free(buffer);
      return RUNDEL_ERR_UNSUPPORTED;
    }
    ru->no_of_cluster=(unsigned int)no_of_cluster;
  }
  if((uint64_t)fat_length * ru->sector_size < (uint64_t)(ru->no_of_cluster + 2) * 2)
  {
    free(buffer);
    return RUNDEL_ERR_INVALID;
  }
  ru->root_offset=ru->part_offset + ((uint64_t)reserved + (uint64_t)ru->fats * fat_length) * ru->sector_size;
  ru->root_size=root_sectors * ru->sector_size;
  ru->data_offset=ru->part_offset + start_data * ru->sector_size;
  if(buffer[0x26]==0x29)
  {
    snprintf(ru->volume_id, sizeof(ru->volume_id), "%02X%02X-%02X%02X",
	buffer[0x2a], buffer[0x29], buffer[0x28], buffer[0x27]);
    memcpy(ru->volume_label, &buffer[0x2b], 11);
    for(i=0; i<11; i++)
      if((unsigned char)ru->volume_label[i]<0x20 || (unsigned char)ru->volume_label[i]>0x7e)
	ru->volume_label[i]=' ';
    for(i=11; i>0 && ru->volume_label[i-1]==' '; i--)
      ru->volume_label[i-1]='\0';
  }
  /* FAT */
  ru->priv->fat=(unsigned int *)MALLOC((ru->no_of_cluster + 2) * sizeof(unsigned int));
  ru->priv->fat_diff=(unsigned char *)MALLOC(ru->no_of_cluster + 2);
  ru->priv->owner=(unsigned int *)MALLOC((ru->no_of_cluster + 2) * sizeof(unsigned int));
  ru->priv->dir_known=(unsigned char *)MALLOC(ru->no_of_cluster + 2);
  {
    unsigned char *buffer2=(unsigned char *)MALLOC(4096);
    const unsigned int per_sector=ru->sector_size / 2;
    const uint64_t fat1=ru->part_offset + (uint64_t)reserved * ru->sector_size;
    unsigned int unreadable=0;
    for(i=0; i < ru->no_of_cluster + 2; i+=per_sector)
    {
      const uint64_t offset=(uint64_t)i * 2;
      int ok1=((unsigned)ru->disk->pread(ru->disk, buffer, ru->sector_size, fat1 + offset)==ru->sector_size);
      const int ok2=(ru->fats==2 && (unsigned)ru->disk->pread(ru->disk, buffer2, ru->sector_size,
	    fat1 + (uint64_t)fat_length * ru->sector_size + offset)==ru->sector_size);
      const uint16_t *p1=(const uint16_t *)(ok1 ? buffer : buffer2);
      const uint16_t *p2=(const uint16_t *)(ok2 ? buffer2 : buffer);
      unsigned int j;
      if(!ok1 && !ok2)
	unreadable++;
      for(j=0; j<per_sector && i+j < ru->no_of_cluster + 2; j++)
      {
	if(!ok1 && !ok2)
	{ /* Unknown: must not be considered as free */
	  ru->priv->fat[i+j]=FAT16_BAD;
	  ru->priv->fat_diff[i+j]=1;
	  continue;
	}
	ru->priv->fat[i+j]=le16(p1[j]);
	if(p1[j]!=p2[j] && i+j>=2)
	{
	  ru->priv->fat_diff[i+j]=1;
	  ru->fat_mismatch++;
	}
      }
    }
    free(buffer2);
    if(unreadable>0)
      log_error("rundel: %u FAT sectors can't be read\n", unreadable);
  }
  free(buffer);
  return RUNDEL_OK;
}

/* Get the list of clusters.
 * Return the number of clusters, *complete is set if the end of chain has been reached */
static unsigned int get_chain(const rundel_t *ru, const unsigned int first_cluster, const unsigned int max, unsigned int **list, int *complete)
{
  unsigned int nbr=0;
  unsigned int cluster=first_cluster;
  unsigned int *clusters=(unsigned int *)MALLOC((max>0 ? max : 1) * sizeof(unsigned int));
  *complete=0;
  while(nbr < max && is_valid_cluster(ru, cluster))
  {
    const unsigned int next=ru->priv->fat[cluster];
    if(next==0)
      break;
    clusters[nbr++]=cluster;
    if(next>=FAT16_EOC)
    {
      *complete=1;
      break;
    }
    cluster=next;
  }
  *list=clusters;
  return nbr;
}

/* ------------------------------------------------------------------ */
/* Scan */

static unsigned int add_live(rundel_t *ru, const char *path, const unsigned int cluster, const uint64_t size, const time_t mtime, const time_t td_ctime)
{
  struct rundel_private *priv=ru->priv;
  live_t *live;
  if(priv->live_nbr==priv->live_max)
  {
    priv->live_max=(priv->live_max==0 ? 256 : 2 * priv->live_max);
    priv->live=(live_t *)xrealloc(priv->live, priv->live_max * sizeof(live_t));
  }
  live=&priv->live[priv->live_nbr++];
  live->path=xstrdup(path);
  live->cluster=cluster;
  live->size=size;
  live->mtime=mtime;
  live->last=(mtime > td_ctime ? mtime : td_ctime);
  return priv->live_nbr;
}

/* Remember which clusters are in use by an existing file.
 * Return 0 if the chain is valid */
static int set_owner(rundel_t *ru, const unsigned int cluster, const unsigned int owner)
{
  unsigned int *list;
  unsigned int i;
  int complete;
  int res=0;
  const unsigned int nbr=get_chain(ru, cluster, ru->no_of_cluster, &list, &complete);
  for(i=0; i<nbr; i++)
  {
    if(ru->priv->owner[list[i]]!=0)
    { /* Loop or cross-linked files */
      res=-1;
      break;
    }
    ru->priv->owner[list[i]]=owner;
  }
  free(list);
  return (complete==0 ? -1 : res);
}

static dirnode_t *add_dir(rundel_t *ru, const char *path, const unsigned int cluster, const unsigned int parent)
{
  struct rundel_private *priv=ru->priv;
  dirnode_t *node=(dirnode_t *)MALLOC(sizeof(*node));
  if(priv->dirs_nbr==priv->dirs_max)
  {
    priv->dirs_max=(priv->dirs_max==0 ? 64 : 2 * priv->dirs_max);
    priv->dirs=(dirnode_t **)xrealloc(priv->dirs, priv->dirs_max * sizeof(dirnode_t *));
  }
  node->path=xstrdup(path);
  node->cluster=cluster;
  node->parent=parent;
  node->deleted=0;
  node->deferred=0;
  node->traversed=0;
  node->mtime=0;
  node->atime=0;
  node->entry=NULL;
  priv->dirs[priv->dirs_nbr++]=node;
  return node;
}

static rundel_entry_t *add_entry(rundel_t *ru, const char *path)
{
  rundel_entry_t *entry=(rundel_entry_t *)MALLOC(sizeof(*entry));
  memset(entry, 0, sizeof(*entry));
  if(ru->entries_nbr==ru->priv->entries_max)
  {
    ru->priv->entries_max=(ru->priv->entries_max==0 ? 256 : 2 * ru->priv->entries_max);
    ru->entries=(rundel_entry_t **)xrealloc(ru->entries, ru->priv->entries_max * sizeof(rundel_entry_t *));
  }
  ru->entries[ru->entries_nbr++]=entry;
  entry->id=ru->entries_nbr;
  entry->path=xstrdup(path);
  entry->name=strrchr(entry->path, '/')+1;
  return entry;
}

/* Is it the "." or ".." entry of a subdirectory ? The dot may have been overwritten */
static int is_dot_entry(const unsigned char *buffer, const unsigned int index)
{
  const unsigned char *entry=&buffer[index * DIR_ENTRY_SIZE];
  if(index>=2 || (entry[11] & ATTR_DIR)==0 || (entry[11] & ATTR_VOLUME)!=0)
    return 0;
  if(entry[0]!='.' && entry[0]!=DELETED_FLAG)
    return 0;
  return (entry[1]==(index==0 ? ' ' : '.') && memcmp(&entry[2], "         ", 9)==0);
}

/* Use the FAT parser from TestDisk to decode the names. As it doesn't give all
 * the metadata, each file is matched with its raw directory entry. */
static void parse_dir(rundel_t *ru, const dirnode_t *node, unsigned char *buffer, const unsigned int size, const unsigned int *clusters)
{
  const struct msdos_dir_entry *raw=(const struct msdos_dir_entry *)buffer;
  const unsigned int raw_nbr=size / DIR_ENTRY_SIZE;
  const struct td_list_head *file_walker=NULL;
  unsigned int index=0;
  file_info_t dir_list;
  TD_INIT_LIST_HEAD(&dir_list.list);
  dir_fat_aux(buffer, size, FLAG_LIST_DELETED|FLAG_LIST_MASK16, &dir_list);
  td_list_for_each(file_walker, &dir_list.list)
  {
    const file_info_t *file=td_list_entry_const(file_walker, const file_info_t, list);
    const struct msdos_dir_entry *de=NULL;
    char *path;
    int valid;
    int is_dir;
    time_t td_ctime;
    unsigned int current;
    while(index < raw_nbr && raw[index].name[0]!=0 && de==NULL)
    {
      const struct msdos_dir_entry *tmp=&raw[index];
      const int is_deleted=(tmp->name[0]==DELETED_FLAG);
      index++;
      if(tmp->attr==ATTR_EXT || (tmp->attr & ATTR_VOLUME)!=0)
	continue;
      if(le16(tmp->start)==file->st_ino && le32(tmp->size)==file->st_size &&
	  is_deleted==((file->status & FILE_STATUS_DELETED)!=0))
	de=tmp;
      else if(is_deleted)
	ru->stats.ignored++;
    }
    if(de==NULL)
      break;
    current=index-1;
    if(node->cluster!=0 && is_dot_entry(buffer, current))
      continue;
    if(strlen(node->path) + 1 + strlen(file->name) > PATH_LEN_MAX)
    {
      log_error("rundel: path is too long in %s\n", node->path);
      ru->stats.dirs_errors++;
      continue;
    }
    path=path_append(node->path, file->name);
    valid=is_valid_raw_entry(de);
    is_dir=((de->attr & ATTR_DIR)!=0);
    td_ctime=dos2time(le16(de->ctime), le16(de->cdate));
    if(node->deleted==0 && de->name[0]!=DELETED_FLAG)
    { /* Existing file or directory */
      const time_t mtime=dos2time(le16(de->time), le16(de->date));
      if(is_dir)
      {
	if(valid && is_valid_cluster(ru, file->st_ino))
	{
	  dirnode_t *child=add_dir(ru, path, file->st_ino, node->cluster);
	  child->mtime=mtime;
	  child->atime=dos2time(0, le16(de->adate));
	}
	else
	  ru->stats.dirs_errors++;
      }
      else
	ru->stats.files_live++;
      if(is_valid_cluster(ru, file->st_ino))
      {
	const unsigned int owner=add_live(ru, path, file->st_ino, file->st_size, mtime, td_ctime);
	if(set_owner(ru, file->st_ino, owner)<0)
	  log_warning("rundel: invalid cluster chain for %s\n", path);
      }
    }
    else
    {
      rundel_entry_t *entry=add_entry(ru, path);
      entry->is_dir=is_dir;
      entry->deleted_parent=node->deleted;
      entry->attr=de->attr;
      entry->cluster=file->st_ino;
      entry->size=file->st_size;
      entry->mtime=dos2time(le16(de->time), le16(de->date));
      entry->ctime=td_ctime;
      entry->atime=dos2time(0, le16(de->adate));
      entry->entry_offset=(clusters==NULL ? ru->root_offset + (uint64_t)current * DIR_ENTRY_SIZE :
	  cluster2offset(ru, clusters[current * DIR_ENTRY_SIZE / ru->cluster_size]) +
	  (current * DIR_ENTRY_SIZE) % ru->cluster_size);
      if(entry->mtime==0)
	entry->warnings|=RUNDEL_W_BAD_DATE;
      if(!valid)
	entry->warnings|=RUNDEL_W_INVALID_ENTRY;
      if(node->entry!=NULL)
	entry->warnings|=(node->entry->warnings & RUNDEL_W_PATH_UNCERTAIN);
      if(is_dir)
      {
	dirnode_t *child=add_dir(ru, path, entry->cluster, node->cluster);
	child->deleted=1;
	child->mtime=entry->mtime;
	child->atime=entry->atime;
	child->entry=entry;
      }
      else
	ru->stats.found++;
    }
    free(path);
  }
  while(index < raw_nbr && raw[index].name[0]!=0)
  {
    if(raw[index].name[0]==DELETED_FLAG && raw[index].attr!=ATTR_EXT && (raw[index].attr & ATTR_VOLUME)==0)
      ru->stats.ignored++;
    index++;
  }
  delete_list_file(&dir_list);
}

static int is_dir_full(const unsigned char *buffer, const unsigned int size)
{
  unsigned int i;
  for(i=0; i<size; i+=DIR_ENTRY_SIZE)
    if(buffer[i]==0)
      return 0;
  return 1;
}

/* Does this cluster look like the following cluster of a directory ? */
static int is_dir_continuation(const rundel_t *ru, const unsigned char *buffer)
{
  unsigned int i;
  unsigned int nbr=0;
  for(i=0; i<ru->cluster_size && buffer[i]!=0; i+=DIR_ENTRY_SIZE)
  {
    const struct msdos_dir_entry *de=(const struct msdos_dir_entry *)&buffer[i];
    if(de->name[0]=='.')
      return 0;
    if(de->attr==ATTR_EXT)
    {
      if(buffer[i+0x0c]!=0 || le16(de->start)!=0)
	return 0;
    }
    else if(!is_valid_raw_entry(de) ||
	(le16(de->start)!=0 && !is_valid_cluster(ru, le16(de->start))))
      return 0;
    else
      nbr++;
  }
  for(; i<ru->cluster_size; i++)
    if(buffer[i]!=0)
      return 0;
  return (nbr>0);
}

static int list_root(rundel_t *ru, dirnode_t *node)
{
  unsigned char *buffer=(unsigned char *)MALLOC(ru->root_size);
  const unsigned int bad=read_source_dir(ru, buffer, ru->root_size, ru->root_offset);
  if(bad>0)
    ru->stats.dirs_errors++;
  if(bad < ru->root_size)
  {
    node->traversed=1;
    ru->stats.dirs++;
    parse_dir(ru, node, buffer, ru->root_size, NULL);
  }
  free(buffer);
  return (bad < ru->root_size ? 0 : -1);
}

static void list_live_dir(rundel_t *ru, dirnode_t *node)
{
  const unsigned int max=DIR_ENTRIES_MAX * DIR_ENTRY_SIZE / ru->cluster_size;
  unsigned int *clusters;
  unsigned char *buffer;
  unsigned int i;
  int complete;
  const unsigned int nbr=get_chain(ru, node->cluster, (max>0 ? max : 1), &clusters, &complete);
  if(nbr==0 || ru->priv->dir_known[node->cluster]!=0)
  {
    ru->stats.dirs_errors++;
    free(clusters);
    return;
  }
  buffer=(unsigned char *)MALLOC((size_t)nbr * ru->cluster_size);
  for(i=0; i<nbr && ru->priv->dir_known[clusters[i]]==0; i++)
  {
    ru->priv->dir_known[clusters[i]]=1;
    if(read_source_dir(ru, buffer + (size_t)i * ru->cluster_size, ru->cluster_size, cluster2offset(ru, clusters[i]))>0)
      complete=0;
  }
  if(complete==0)
    ru->stats.dirs_errors++;
  if(is_dot_entry(buffer, 0) && is_dot_entry(buffer, 1))
  {
    node->traversed=1;
    ru->stats.dirs++;
    parse_dir(ru, node, buffer, i * ru->cluster_size, clusters);
  }
  else
  {
    log_error("rundel: %s isn't a valid directory\n", node->path);
    if(complete!=0)
      ru->stats.dirs_errors++;
  }
  free(buffer);
  free(clusters);
}

static void set_dir_lost(rundel_t *ru, const dirnode_t *node, const unsigned int warning)
{
  node->entry->warnings|=warning;
  node->entry->forecast=RUNDEL_ST_UNRECOVERABLE;
  node->entry->status=RUNDEL_ST_UNRECOVERABLE;
  ru->stats.dirs_deleted_lost++;
}

/* Return 1 if the directory must be processed later */
static int list_deleted_dir(rundel_t *ru, dirnode_t *node)
{
  struct rundel_private *priv=ru->priv;
  rundel_entry_t *entry=node->entry;
  const unsigned int max_tmp=DIR_ENTRIES_MAX * DIR_ENTRY_SIZE / ru->cluster_size;
  const unsigned int max=(max_tmp>0 ? max_tmp : 1);
  unsigned int *clusters;
  unsigned char *buffer;
  unsigned int nbr=0;
  unsigned int i;
  if((entry->warnings & RUNDEL_W_INVALID_ENTRY)!=0)
  {
    set_dir_lost(ru, node, 0);
    return 0;
  }
  if(!is_valid_cluster(ru, node->cluster))
  {
    set_dir_lost(ru, node, RUNDEL_W_BAD_START);
    return 0;
  }
  if(priv->owner[node->cluster]!=0)
  {
    const live_t *live=&priv->live[priv->owner[node->cluster]-1];
    entry->related=live->path;
    set_dir_lost(ru, node, RUNDEL_W_START_REUSED |
	(live->cluster==node->cluster && live->mtime==node->mtime ? RUNDEL_W_STILL_EXISTS : 0));
    return 0;
  }
  if(priv->dir_known[node->cluster]!=0)
  {
    set_dir_lost(ru, node, RUNDEL_W_CONFLICT);
    return 0;
  }
  buffer=(unsigned char *)MALLOC(ru->cluster_size);
  if(read_source_dir(ru, buffer, ru->cluster_size, cluster2offset(ru, node->cluster))>0)
    entry->warnings|=RUNDEL_W_READ_ERROR;
  /* "." must point to this directory */
  if(!is_dot_entry(buffer, 0) || !is_dot_entry(buffer, 1) ||
      le16(((const struct msdos_dir_entry *)buffer)->start)!=node->cluster)
  {
    set_dir_lost(ru, node, RUNDEL_W_NOT_A_DIR);
    free(buffer);
    return 0;
  }
  /* ".." should point to the parent directory */
  if(le16(((const struct msdos_dir_entry *)&buffer[DIR_ENTRY_SIZE])->start)!=node->parent)
  {
    if(node->deferred==0)
    {
      node->deferred=1;
      free(buffer);
      return 1;
    }
    entry->warnings|=RUNDEL_W_PATH_UNCERTAIN;
  }
  if(priv->fat[node->cluster]!=0)
  { /* The FAT chain hasn't been released */
    int complete;
    nbr=get_chain(ru, node->cluster, max, &clusters, &complete);
    for(i=1; i<nbr && priv->owner[clusters[i]]==0 && priv->dir_known[clusters[i]]==0; i++);
    if(nbr==0)
      clusters[nbr++]=node->cluster;
    else if(i<nbr)
    {
      nbr=i;
      complete=0;
    }
    if(complete==0)
      entry->warnings|=RUNDEL_W_BAD_CHAIN|RUNDEL_W_DIR_INCOMPLETE;
    entry->method=RUNDEL_METHOD_CHAIN;
    buffer=(unsigned char *)xrealloc(buffer, (size_t)nbr * ru->cluster_size);
    for(i=1; i<nbr; i++)
      if(read_source_dir(ru, buffer + (size_t)i * ru->cluster_size, ru->cluster_size, cluster2offset(ru, clusters[i]))>0)
	entry->warnings|=RUNDEL_W_READ_ERROR;
  }
  else
  {
    clusters=(unsigned int *)MALLOC(max * sizeof(unsigned int));
    clusters[nbr++]=node->cluster;
    entry->method=RUNDEL_METHOD_CONTIGUOUS;
    /* The following cluster is only used if it is free and really looks like a directory */
    while(is_dir_full(buffer + (size_t)(nbr-1) * ru->cluster_size, ru->cluster_size))
    {
      const unsigned int next=node->cluster + nbr;
      if(nbr<max && is_valid_cluster(ru, next) && priv->fat[next]==0 &&
	  priv->fat_diff[next]==0 && priv->dir_known[next]==0)
      {
	buffer=(unsigned char *)xrealloc(buffer, (size_t)(nbr+1) * ru->cluster_size);
	if(read_source_dir(ru, buffer + (size_t)nbr * ru->cluster_size, ru->cluster_size, cluster2offset(ru, next))==0 &&
	    is_dir_continuation(ru, buffer + (size_t)nbr * ru->cluster_size))
	{
	  clusters[nbr++]=next;
	  continue;
	}
      }
      entry->warnings|=RUNDEL_W_DIR_INCOMPLETE;
      break;
    }
  }
  for(i=0; i<nbr; i++)
    priv->dir_known[clusters[i]]=1;
  entry->extents=(rundel_extent_t *)MALLOC(nbr * sizeof(rundel_extent_t));
  for(i=0; i<nbr; i++)
  {
    entry->extents[i].start=clusters[i];
    entry->extents[i].nbr=1;
  }
  entry->extents_nbr=nbr;
  entry->forecast=RUNDEL_ST_RECOVERED;
  entry->status=RUNDEL_ST_RECOVERED;
  node->traversed=1;
  ru->stats.dirs++;
  ru->stats.dirs_deleted++;
  parse_dir(ru, node, buffer, nbr * ru->cluster_size, clusters);
  free(buffer);
  free(clusters);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Forecast */

static void add_cluster(rundel_entry_t *entry, unsigned int *allocated, const unsigned int cluster)
{
  if(entry->extents_nbr>0)
  {
    rundel_extent_t *last=&entry->extents[entry->extents_nbr-1];
    if((cluster==0 && last->start==0) || (cluster!=0 && last->start!=0 && last->start + last->nbr==cluster))
    {
      last->nbr++;
      return;
    }
  }
  if(entry->extents_nbr==*allocated)
  {
    *allocated=(*allocated==0 ? 4 : 2 * *allocated);
    entry->extents=(rundel_extent_t *)xrealloc(entry->extents, *allocated * sizeof(rundel_extent_t));
  }
  entry->extents[entry->extents_nbr].start=cluster;
  entry->extents[entry->extents_nbr].nbr=1;
  entry->extents_nbr++;
}

/* Was this cluster already in use when the deleted file has been written ? */
static int is_used_before(const rundel_t *ru, const unsigned int cluster, const rundel_entry_t *entry)
{
  const unsigned int owner=ru->priv->owner[cluster];
  time_t written=entry->mtime;
  if(owner==0 || written==0)
    return 0;
  if(entry->ctime!=0 && entry->ctime < written)
    written=entry->ctime;
  return (ru->priv->live[owner-1].last!=0 && ru->priv->live[owner-1].last < written);
}

static void plan_file(const rundel_t *ru, rundel_entry_t *entry)
{
  const struct rundel_private *priv=ru->priv;
  const unsigned int needed=size2clusters(ru, entry->size);
  unsigned int allocated=0;
  unsigned int used=0;
  unsigned int used_before=0;
  unsigned int cluster;
  unsigned int i;
  entry->forecast=RUNDEL_ST_UNRECOVERABLE;
  if((entry->warnings & RUNDEL_W_INVALID_ENTRY)!=0)
    return;
  if(entry->size==0)
  {
    entry->method=RUNDEL_METHOD_EMPTY;
    entry->forecast=RUNDEL_ST_RECOVERED;
    return;
  }
  if(!is_valid_cluster(ru, entry->cluster))
  {
    entry->warnings|=RUNDEL_W_BAD_START;
    return;
  }
  if(needed > ru->no_of_cluster)
  {
    entry->warnings|=RUNDEL_W_BAD_SIZE;
    return;
  }
  if(priv->owner[entry->cluster]!=0)
  {
    const live_t *live=&priv->live[priv->owner[entry->cluster]-1];
    entry->warnings|=RUNDEL_W_START_REUSED;
    if(live->cluster==entry->cluster && live->size==entry->size && live->mtime==entry->mtime)
      entry->warnings|=RUNDEL_W_STILL_EXISTS;
    entry->related=live->path;
    return;
  }
  if(priv->fat[entry->cluster]!=0)
  { /* In use but not by an existing file: the FAT chain may still be there */
    unsigned int *clusters;
    int complete;
    const unsigned int nbr=get_chain(ru, entry->cluster, needed, &clusters, &complete);
    for(i=0; i<nbr && priv->owner[clusters[i]]==0; i++);
    if(complete==0 || nbr!=needed || i<nbr)
    {
      entry->warnings|=RUNDEL_W_BAD_CHAIN;
      free(clusters);
      return;
    }
    for(i=0; i<nbr; i++)
      add_cluster(entry, &allocated, clusters[i]);
    free(clusters);
    entry->method=RUNDEL_METHOD_CHAIN;
    if(ru->stats.dirs_errors>0)
      entry->warnings|=RUNDEL_W_OWNER_UNKNOWN;
  }
  else
  {
    entry->warnings|=RUNDEL_W_ASSUMED_CONTIGUOUS;
    /* First hypothesis: when the file has been written, the clusters already
     * used by older files have been skipped */
    for(i=0, cluster=entry->cluster; i<needed && is_valid_cluster(ru, cluster); cluster++)
    {
      if(priv->fat[cluster]==0)
      {
	add_cluster(entry, &allocated, cluster);
	i++;
      }
      else
      {
	used++;
	if(is_used_before(ru, cluster, entry))
	  used_before++;
	if(entry->related==NULL && priv->owner[cluster]!=0)
	  entry->related=priv->live[priv->owner[cluster]-1].path;
      }
    }
    entry->method=(used==0 ? RUNDEL_METHOD_CONTIGUOUS : RUNDEL_METHOD_SKIP_USED);
    if(used>used_before)
    { /* Otherwise the file has been overwritten: don't include data from another file */
      entry->extents_nbr=0;
      entry->related=NULL;
      used=0;
      for(i=0; i<needed && is_valid_cluster(ru, entry->cluster + i); i++)
      {
	cluster=entry->cluster + i;
	if(priv->fat[cluster]==0)
	  add_cluster(entry, &allocated, cluster);
	else
	{
	  add_cluster(entry, &allocated, 0);
	  used++;
	  if(entry->related==NULL && priv->owner[cluster]!=0)
	    entry->related=priv->live[priv->owner[cluster]-1].path;
	}
      }
      entry->method=(used==0 ? RUNDEL_METHOD_CONTIGUOUS : RUNDEL_METHOD_ZERO_USED);
    }
    if(used>0)
      entry->warnings|=RUNDEL_W_CLUSTERS_REUSED;
    if(i<needed)
      entry->warnings|=RUNDEL_W_TRUNCATED;
  }
  for(i=0; i<entry->extents_nbr; i++)
  {
    if(entry->extents[i].start!=0)
    {
      unsigned int j;
      for(j=0; j<entry->extents[i].nbr; j++)
	if(priv->fat_diff[entry->extents[i].start+j]!=0)
	  entry->warnings|=RUNDEL_W_FAT_MISMATCH;
    }
  }
  entry->forecast=RUNDEL_ST_RECOVERED;
}

/* The first character of a 8.3 filename is lost, prefer another entry */
static int is_better_name(const rundel_entry_t *a, const rundel_entry_t *b)
{
  if((a->warnings & RUNDEL_W_PATH_UNCERTAIN)!=(b->warnings & RUNDEL_W_PATH_UNCERTAIN))
    return ((a->warnings & RUNDEL_W_PATH_UNCERTAIN)==0);
  return (a->name[0]!='_' && b->name[0]=='_');
}

static void find_duplicates(rundel_t *ru)
{
  /* Entries by start cluster: head[cluster] and next[] are index+1 */
  unsigned int *head=(unsigned int *)MALLOC((ru->no_of_cluster + 2) * sizeof(unsigned int));
  unsigned int *next=(unsigned int *)MALLOC((ru->entries_nbr + 1) * sizeof(unsigned int));
  unsigned int i;
  for(i=0; i<ru->entries_nbr; i++)
  {
    rundel_entry_t *entry=ru->entries[i];
    unsigned int j;
    if(entry->is_dir || entry->extents_nbr==0)
      continue;
    for(j=head[entry->cluster]; j!=0; j=next[j-1])
    {
      rundel_entry_t *other=ru->entries[j-1];
      if(other->forecast!=RUNDEL_ST_DUPLICATE &&
	  other->size==entry->size && other->mtime==entry->mtime)
      {
	rundel_entry_t *keep=(is_better_name(entry, other) ? entry : other);
	rundel_entry_t *drop=(keep==entry ? other : entry);
	drop->forecast=RUNDEL_ST_DUPLICATE;
	drop->related=keep->path;
	break;
      }
    }
    next[i]=head[entry->cluster];
    head[entry->cluster]=i+1;
  }
  free(head);
  free(next);
}

/* Several deleted files can't have used the same cluster at the same time */
static void find_conflicts(rundel_t *ru)
{
  unsigned int *first=(unsigned int *)MALLOC((ru->no_of_cluster + 2) * sizeof(unsigned int));
  unsigned int *last=(unsigned int *)MALLOC((ru->no_of_cluster + 2) * sizeof(unsigned int));
  int pass;
  for(pass=0; pass<2; pass++)
  {
    unsigned int i;
    for(i=0; i<ru->entries_nbr; i++)
    {
      rundel_entry_t *entry=ru->entries[i];
      unsigned int j;
      if(entry->forecast!=RUNDEL_ST_RECOVERED)
	continue;
      for(j=0; j<entry->extents_nbr; j++)
      {
	unsigned int k;
	if(entry->extents[j].start==0)
	  continue;
	for(k=0; k<entry->extents[j].nbr; k++)
	{
	  const unsigned int cluster=entry->extents[j].start+k;
	  if(pass==0)
	  {
	    if(first[cluster]==0)
	      first[cluster]=i+1;
	    last[cluster]=i+1;
	  }
	  else if(first[cluster]!=last[cluster])
	  {
	    entry->warnings|=RUNDEL_W_CONFLICT;
	    if(entry->related==NULL)
	      entry->related=ru->entries[(first[cluster]!=i+1 ? first[cluster] : last[cluster])-1]->path;
	  }
	}
      }
    }
  }
  free(first);
  free(last);
}

static int notify(const rundel_t *ru, const rundel_phase_t phase, const char *path)
{
  if(ru->progress==NULL)
    return 0;
  return ru->progress(ru->progress_user, phase, &ru->stats, path);
}

rundel_t *rundel_new(disk_t *disk, const partition_t *partition, rundel_progress_t progress, void *user)
{
  rundel_t *ru=(rundel_t *)MALLOC(sizeof(*ru));
  memset(ru, 0, sizeof(*ru));
  ru->priv=(struct rundel_private *)MALLOC(sizeof(*ru->priv));
  memset(ru->priv, 0, sizeof(*ru->priv));
  ru->disk=disk;
  ru->progress=progress;
  ru->progress_user=user;
  ru->time_start=time(NULL);
  ru->result=open_fat16(ru, partition);
  return ru;
}

void rundel_free(rundel_t *ru)
{
  unsigned int i;
  if(ru==NULL)
    return;
  for(i=0; i<ru->entries_nbr; i++)
  {
    free(ru->entries[i]->path);
    free(ru->entries[i]->extents);
    free(ru->entries[i]->output);
    free(ru->entries[i]);
  }
  free(ru->entries);
  for(i=0; i<ru->priv->live_nbr; i++)
    free(ru->priv->live[i].path);
  free(ru->priv->live);
  for(i=0; i<ru->priv->dirs_nbr; i++)
  {
    free(ru->priv->dirs[i]->path);
    free(ru->priv->dirs[i]);
  }
  free(ru->priv->dirs);
  free(ru->priv->fat);
  free(ru->priv->fat_diff);
  free(ru->priv->owner);
  free(ru->priv->dir_known);
  free(ru->priv);
  free(ru->session_dir);
  free(ru);
}

rundel_result_t rundel_scan(rundel_t *ru)
{
  struct rundel_private *priv=ru->priv;
  unsigned int i;
  int pass;
  if(ru->result!=RUNDEL_OK)
    return ru->result;
  if(list_root(ru, add_dir(ru, "", 0, 0))<0)
  {
    ru->result=RUNDEL_ERR_IO;
    return ru->result;
  }
  /* Existing directories first: it's required to know which clusters are in use.
   * priv->dirs is growing. */
  for(i=1; i<priv->dirs_nbr; i++)
  {
    if(priv->dirs[i]->deleted!=0)
      continue;
    if(notify(ru, RUNDEL_PHASE_SCAN, priv->dirs[i]->path)!=0)
    {
      ru->result=RUNDEL_STOPPED;
      break;
    }
    list_live_dir(ru, priv->dirs[i]);
  }
  /* Deleted directories. The ones with an unexpected parent are done in the second
   * pass, as the cluster may belong to a directory not yet found.
   * If the list of existing files is incomplete, nothing can be trusted. */
  for(pass=0; pass<2 && ru->result==RUNDEL_OK; pass++)
  {
    for(i=1; i<priv->dirs_nbr; i++)
    {
      dirnode_t *node=priv->dirs[i];
      if(node->deleted==0 || node->traversed!=0 || node->entry->forecast!=RUNDEL_ST_PENDING)
	continue;
      if(pass==0 && node->deferred!=0)
	continue;
      if(notify(ru, RUNDEL_PHASE_SCAN, node->path)!=0)
      {
	ru->result=RUNDEL_STOPPED;
	break;
      }
      list_deleted_dir(ru, node);
      /* During the second pass, a new subdirectory may be deferred: do it again */
      if(pass==1 && node->deferred!=0 && node->traversed==0 && node->entry->forecast==RUNDEL_ST_PENDING)
	list_deleted_dir(ru, node);
    }
  }
  if(ru->result==RUNDEL_OK)
  {
    for(i=0; i<ru->entries_nbr; i++)
      if(ru->entries[i]->is_dir==0)
	plan_file(ru, ru->entries[i]);
    find_duplicates(ru);
    find_conflicts(ru);
    for(i=0; i<ru->entries_nbr; i++)
    {
      rundel_entry_t *entry=ru->entries[i];
      if(entry->is_dir==0 && entry->forecast==RUNDEL_ST_RECOVERED && (entry->warnings & WARN_PARTIAL)!=0)
	entry->forecast=RUNDEL_ST_PARTIAL;
    }
    priv->forecast_done=1;
  }
  ru->time_end=time(NULL);
  rundel_select(ru, NULL);
  return ru->result;
}

unsigned int rundel_select(rundel_t *ru, const char *extensions)
{
  unsigned int i;
  ru->stats.selected=0;
  ru->stats.bytes_total=0;
  for(i=0; i<ru->entries_nbr; i++)
  {
    rundel_entry_t *entry=ru->entries[i];
    entry->selected=0;
    if(extensions==NULL || extensions[0]=='\0')
      entry->selected=1;
    else if(entry->is_dir==0)
    {
      const char *ext=strrchr(entry->name, '.');
      const char *p=extensions;
      while(ext!=NULL && *p!='\0' && entry->selected==0)
      {
	size_t len;
	p+=strspn(p, " .,;+*");
	len=strcspn(p, " .,;+*");
	if(len>0 && len==strlen(ext+1) && strncasecmp(p, ext+1, len)==0)
	  entry->selected=1;
	p+=len;
      }
    }
    if(entry->is_dir==0 && entry->selected!=0)
    {
      ru->stats.selected++;
      if(entry->forecast==RUNDEL_ST_RECOVERED || entry->forecast==RUNDEL_ST_PARTIAL)
	ru->stats.bytes_total+=entry->size;
    }
  }
  return ru->stats.selected;
}

/* ------------------------------------------------------------------ */
/* Recovery */

static int do_mkdir(const char *path)
{
#ifdef __MINGW32__
  return mkdir(path);
#else
  return mkdir(path, 0775);
#endif
}

rundel_result_t rundel_open_session(rundel_t *ru, const char *dst)
{
  char name[64];
  const time_t now=time(NULL);
  const struct tm *tm_p=localtime(&now);
  const rundel_dst_t dst_check=rundel_dst_check(ru->disk->device, dst);
  unsigned int i;
  if(dst_check==RUNDEL_DST_SAME || dst_check==RUNDEL_DST_ERROR)
  {
    log_error("rundel: destination %s refused: %s\n", dst,
	(dst_check==RUNDEL_DST_SAME ? "it is stored on the source" : "not a directory"));
    return RUNDEL_ERR_DST;
  }
  ru->dst_unverified=(dst_check==RUNDEL_DST_UNKNOWN);
  if(tm_p==NULL || strftime(name, sizeof(name), "recoverfs_%Y%m%d_%H%M%S", tm_p)==0)
    strcpy(name, "recoverfs");
  free(ru->session_dir);
  ru->session_dir=(char *)MALLOC(strlen(dst) + sizeof(name) + 16);
  for(i=0; i<1000; i++)
  {
    if(i==0)
      sprintf(ru->session_dir, "%s/%s", dst, name);
    else
      sprintf(ru->session_dir, "%s/%s_%u", dst, name, i);
    if(do_mkdir(ru->session_dir)==0)
      return RUNDEL_OK;
    if(errno!=EEXIST)
      break;
  }
  log_error("rundel: can't create %s: %s\n", ru->session_dir, strerror(errno));
  {
    const int no_space=(errno==ENOSPC);
    free(ru->session_dir);
    ru->session_dir=NULL;
    return (no_space ? RUNDEL_ERR_NOSPACE : RUNDEL_ERR_DST);
  }
}

#if defined(__MINGW32__) || defined(__CYGWIN__) || defined(DJGPP)
static int is_reserved_name(const char *name)
{
  static const char * const reserved[]= { "CON", "PRN", "AUX", "NUL", NULL };
  const size_t len=strcspn(name, ". ");
  unsigned int i;
  for(i=0; reserved[i]!=NULL; i++)
    if(len==3 && strncasecmp(name, reserved[i], 3)==0)
      return 1;
  return (len==4 && (strncasecmp(name, "COM", 3)==0 || strncasecmp(name, "LPT", 3)==0) &&
      name[3]>='0' && name[3]<='9');
}
#endif

/* Convert a path component to a filename valid on the destination.
 * dst must be at least COMPONENT_LEN_MAX+2 bytes */
static void convert_component(char *dst, const char *src, const size_t src_len)
{
  char *tmp=(char *)MALLOC(src_len+1);
  char *local;
  size_t len;
  const char *ext;
  memcpy(tmp, src, src_len);
  tmp[src_len]='\0';
  local=gen_local_filename(tmp);
  free(tmp);
  if(local[0]=='\0' || strcmp(local, ".")==0 || strcmp(local, "..")==0)
  {
    strcpy(dst, "_");
    free(local);
    return;
  }
#if defined(__MINGW32__) || defined(__CYGWIN__) || defined(DJGPP)
  if(is_reserved_name(local))
    *dst++='_';
#endif
  len=strlen(local);
  if(len <= COMPONENT_LEN_MAX)
  {
    strcpy(dst, local);
    free(local);
    return;
  }
  /* Too long once encoded in UTF-8. Keep the extension, don't cut a character */
  ext=strrchr(local, '.');
  if(ext==NULL || strlen(ext)>16)
    ext=&local[len];
  len=COMPONENT_LEN_MAX - strlen(ext);
  while(len>0 && (local[len] & 0xc0)==0x80)
    len--;
  memcpy(dst, local, len);
  strcpy(&dst[len], ext);
  free(local);
}

/* Write the name with a suffix: IMG.JPG => IMG_dup1.JPG */
static void name_with_suffix(char *dst, const char *name, const unsigned int nbr, const int is_dir)
{
  const char *ext=(is_dir ? NULL : strrchr(name, '.'));
  if(nbr==0)
    strcpy(dst, name);
  else if(ext==NULL || ext==name)
    sprintf(dst, "%s_dup%u", name, nbr);
  else
    sprintf(dst, "%.*s_dup%u%s", (int)(ext-name), name, nbr, ext);
}

/* Create the directories for path in session_dir/tree.
 * Return the absolute path, without the last component if last is not NULL */
static char *make_dirs(const rundel_t *ru, const char *tree, const char *path, char *last)
{
  const size_t len_max=strlen(ru->session_dir) + 1 + strlen(tree) + 3 * strlen(path) + 256;
  char *res=(char *)MALLOC(len_max);
  const char *p=path;
  sprintf(res, "%s/%s", ru->session_dir, tree);
  if(do_mkdir(res)<0 && errno!=EEXIST)
  {
    free(res);
    return NULL;
  }
  while(*p=='/')
  {
    char component[COMPONENT_LEN_MAX+16];
    const size_t len=strcspn(p+1, "/");
    convert_component(component, p+1, len);
    p+=1+len;
    if(*p=='\0' && last!=NULL)
      strcpy(last, component);
    else
    {
      const size_t pos=strlen(res);
      unsigned int i;
      for(i=0; i<COLLISION_MAX; i++)
      {
	struct stat st;
	char name[COMPONENT_LEN_MAX+48];
	name_with_suffix(name, component, i, 1);
	if(pos + 1 + strlen(name) >= len_max)
	  res=(char *)xrealloc(res, pos + 1 + strlen(name) + 1);
	sprintf(&res[pos], "/%s", name);
	if(do_mkdir(res)==0)
	  break;
	/* A file may already use this name */
	if(errno!=EEXIST || (stat(res, &st)==0 && S_ISDIR(st.st_mode)))
	  break;
      }
      {
	struct stat st;
	if(stat(res, &st)!=0 || !S_ISDIR(st.st_mode))
	{
	  free(res);
	  return NULL;
	}
      }
    }
  }
  return res;
}

/* Move the temporary file to its final location. An existing file is never replaced:
 * the name is reserved with O_EXCL before the rename. */
static char *move_file(const rundel_t *ru, const char *tmp_filename, const char *tree, const char *path)
{
  char component[COMPONENT_LEN_MAX+16];
  char *dir=make_dirs(ru, tree, path, component);
  char *filename;
  unsigned int i;
  if(dir==NULL)
    return NULL;
  filename=(char *)MALLOC(strlen(dir) + sizeof(component) + 64);
  for(i=0; i<COLLISION_MAX; i++)
  {
    char name[COMPONENT_LEN_MAX+48];
    int fd;
    name_with_suffix(name, component, i, 0);
    sprintf(filename, "%s/%s", dir, name);
    fd=open(filename, O_CREAT|O_EXCL|O_WRONLY|O_BINARY, 0644);
    if(fd>=0)
    {
      close(fd);
#if defined(__MINGW32__) || defined(DJGPP)
      /* rename() doesn't replace an existing file */
      unlink(filename);
#endif
      if(rename(tmp_filename, filename)==0)
      {
	free(dir);
	return filename;
      }
      {
	const int err=errno;
	unlink(filename);
	errno=err;
      }
      break;
    }
    if(errno!=EEXIST)
      break;
  }
  log_error("rundel: can't create %s: %s\n", filename, strerror(errno));
  free(filename);
  free(dir);
  return NULL;
}

typedef struct
{
  int all_00;
  int all_ff;
} blank_t;

static void update_blank(blank_t *blank, const unsigned char *buffer, const unsigned int size)
{
  unsigned int i;
  for(i=0; i<size && blank->all_00!=0; i++)
    if(buffer[i]!=0)
      blank->all_00=0;
  for(i=0; i<size && blank->all_ff!=0; i++)
    if(buffer[i]!=0xff)
      blank->all_ff=0;
}

static rundel_result_t copy_data(rundel_t *ru, rundel_entry_t *entry, FILE *f_out, unsigned char *buffer)
{
  const unsigned int buffer_clusters=COPY_BUFFER_SIZE / ru->cluster_size;
  uint64_t remaining=entry->size;
  blank_t blank;
  unsigned int i;
  blank.all_00=1;
  blank.all_ff=1;
  for(i=0; i<entry->extents_nbr && remaining>0; i++)
  {
    unsigned int done=0;
    while(done < entry->extents[i].nbr && remaining>0)
    {
      const unsigned int left=entry->extents[i].nbr - done;
      const unsigned int nbr=(left < buffer_clusters ? left : buffer_clusters);
      const uint64_t size_max=(uint64_t)nbr * ru->cluster_size;
      const unsigned int size=(unsigned int)(size_max < remaining ? size_max : remaining);
      if(entry->extents[i].start==0)
      {
	memset(buffer, 0, size);
	entry->missing_size+=size;
      }
      else
      {
	const unsigned int bad=read_source(ru, buffer, size, cluster2offset(ru, entry->extents[i].start + done));
	if(bad>0)
	{
	  entry->warnings|=RUNDEL_W_READ_ERROR;
	  entry->missing_size+=bad;
	}
	if(bad<size)
	  update_blank(&blank, buffer, size);
      }
      if(fwrite(buffer, 1, size, f_out)!=size)
	return ((errno==ENOSPC
#ifdef EDQUOT
	      || errno==EDQUOT
#endif
	      ) ? RUNDEL_ERR_NOSPACE : RUNDEL_ERR_DST);
      remaining-=size;
      entry->written_size+=size;
      ru->stats.bytes_done+=size;
      done+=nbr;
      if(notify(ru, RUNDEL_PHASE_RECOVER, entry->path)!=0)
	return RUNDEL_STOPPED;
    }
  }
  /* End of the file is missing */
  entry->missing_size+=remaining;
  ru->stats.bytes_done+=remaining;
  if(fflush(f_out)!=0)
    return (errno==ENOSPC ? RUNDEL_ERR_NOSPACE : RUNDEL_ERR_DST);
  if(entry->size>0 && entry->missing_size < entry->size && (blank.all_00!=0 || blank.all_ff!=0))
    entry->warnings|=RUNDEL_W_BLANK;
  return RUNDEL_OK;
}

static rundel_result_t recover_file(rundel_t *ru, rundel_entry_t *entry, unsigned char *buffer)
{
  char *tmp_filename=(char *)MALLOC(strlen(ru->session_dir) + 1 + sizeof(TMP_FILENAME));
  char *filename;
  FILE *f_out=NULL;
  rundel_result_t res;
  int fd;
  sprintf(tmp_filename, "%s/%s", ru->session_dir, TMP_FILENAME);
  fd=open(tmp_filename, O_CREAT|O_EXCL|O_RDWR|O_BINARY, 0644);
  if(fd>=0)
  {
    f_out=fdopen(fd, "w+b");
    if(f_out==NULL)
    {
      close(fd);
      unlink(tmp_filename);
    }
  }
  if(f_out==NULL)
  {
    const int no_space=(errno==ENOSPC);
    log_error("rundel: can't create %s: %s\n", tmp_filename, strerror(errno));
    free(tmp_filename);
    entry->warnings|=RUNDEL_W_WRITE_ERROR;
    entry->status=RUNDEL_ST_FAILED;
    /* No need to try the other files */
    return (no_space ? RUNDEL_ERR_NOSPACE : RUNDEL_ERR_DST);
  }
  res=copy_data(ru, entry, f_out, buffer);
  if(res==RUNDEL_OK && entry->missing_size < entry->size)
  {
    entry->check=rundel_check_content(f_out, entry->written_size, entry->name);
    if(entry->check==RUNDEL_CHECK_MISMATCH)
      entry->warnings|=RUNDEL_W_CONTENT_MISMATCH;
  }
  if(fclose(f_out)!=0 && res==RUNDEL_OK)
    res=(errno==ENOSPC ? RUNDEL_ERR_NOSPACE : RUNDEL_ERR_DST);
  if(res!=RUNDEL_OK)
  {
    unlink(tmp_filename);
    free(tmp_filename);
    entry->written_size=0;
    entry->missing_size=0;
    if(res!=RUNDEL_STOPPED)
    {
      entry->warnings|=RUNDEL_W_WRITE_ERROR;
      entry->status=RUNDEL_ST_FAILED;
    }
    return res;
  }
  if(entry->size>0 && entry->missing_size>=entry->size)
  { /* Nothing has been read */
    unlink(tmp_filename);
    free(tmp_filename);
    entry->written_size=0;
    entry->status=RUNDEL_ST_FAILED;
    return RUNDEL_OK;
  }
  entry->status=((entry->warnings & WARN_PARTIAL)!=0 ? RUNDEL_ST_PARTIAL : RUNDEL_ST_RECOVERED);
  filename=move_file(ru, tmp_filename, (entry->status==RUNDEL_ST_RECOVERED ? "recovered" : "partial"), entry->path);
  if(filename==NULL)
  {
    const int no_space=(errno==ENOSPC);
    unlink(tmp_filename);
    free(tmp_filename);
    entry->written_size=0;
    entry->warnings|=RUNDEL_W_WRITE_ERROR;
    entry->status=RUNDEL_ST_FAILED;
    return (no_space ? RUNDEL_ERR_NOSPACE : RUNDEL_OK);
  }
  free(tmp_filename);
  if(entry->mtime!=0)
    set_date(filename, (entry->atime!=0 ? entry->atime : entry->mtime), entry->mtime);
  if((entry->attr & ATTR_RO)!=0)
    set_mode(filename, LINUX_S_IRUGO);
  entry->output=xstrdup(&filename[strlen(ru->session_dir)+1]);
  free(filename);
  return RUNDEL_OK;
}

/* Restore the timestamps of the directories, once all the files have been written */
static void set_dirs_date(const rundel_t *ru)
{
  static const char * const trees[]= { "recovered", "partial" };
  unsigned int i;
  for(i=1; i<ru->priv->dirs_nbr; i++)
  {
    const dirnode_t *node=ru->priv->dirs[i];
    unsigned int j;
    if(node->mtime==0)
      continue;
    for(j=0; j<2; j++)
    {
      struct stat st;
      char *path=(char *)MALLOC(strlen(ru->session_dir) + 32 + 3 * strlen(node->path));
      const char *p=node->path;
      sprintf(path, "%s/%s", ru->session_dir, trees[j]);
      while(*p=='/' && strlen(node->path) < PATH_LEN_MAX)
      {
	const size_t len=strcspn(p+1, "/");
	char component[COMPONENT_LEN_MAX+16];
	convert_component(component, p+1, len);
	strcat(path, "/");
	strcat(path, component);
	p+=1+len;
      }
      if(stat(path, &st)==0 && S_ISDIR(st.st_mode))
	set_date(path, (node->atime!=0 ? node->atime : node->mtime), node->mtime);
      free(path);
    }
  }
}

rundel_result_t rundel_recover(rundel_t *ru)
{
  unsigned char *buffer;
  unsigned int i;
  /* If the scan has been stopped, the clusters in use aren't all known */
  if(ru->priv->forecast_done==0)
    return ru->result;
  if(ru->session_dir==NULL)
    return RUNDEL_ERR_DST;
  ru->result=RUNDEL_OK;
  ru->time_recover=time(NULL);
  /* At least one cluster, up to 128*4096 bytes */
  buffer=(unsigned char *)MALLOC(COPY_BUFFER_SIZE);
  memset(ru->stats.by_status, 0, sizeof(ru->stats.by_status));
  ru->stats.done=0;
  ru->stats.bytes_done=0;
  for(i=0; i<ru->entries_nbr; i++)
  {
    rundel_entry_t *entry=ru->entries[i];
    if(entry->is_dir)
      continue;
    entry->status=RUNDEL_ST_PENDING;
    entry->warnings&=~(unsigned int)WARN_RUNTIME;
    entry->check=RUNDEL_CHECK_NONE;
    entry->missing_size=0;
    entry->written_size=0;
    free(entry->output);
    entry->output=NULL;
  }
  for(i=0; i<ru->entries_nbr; i++)
  {
    rundel_entry_t *entry=ru->entries[i];
    rundel_result_t res=RUNDEL_OK;
    if(entry->selected==0)
      continue;
    if(notify(ru, RUNDEL_PHASE_RECOVER, entry->path)!=0)
    {
      ru->result=RUNDEL_STOPPED;
      break;
    }
    if(entry->is_dir)
    {
      if(entry->status==RUNDEL_ST_RECOVERED)
	free(make_dirs(ru, "recovered", entry->path, NULL));
      continue;
    }
    if(entry->forecast==RUNDEL_ST_RECOVERED || entry->forecast==RUNDEL_ST_PARTIAL)
      res=recover_file(ru, entry, buffer);
    else
      entry->status=entry->forecast;
    if(entry->status!=RUNDEL_ST_PENDING)
    {
      ru->stats.by_status[entry->status]++;
      ru->stats.done++;
    }
    if(res!=RUNDEL_OK)
    {
      ru->result=res;
      break;
    }
  }
  free(buffer);
  set_dirs_date(ru);
  ru->time_end=time(NULL);
  return ru->result;
}

void rundel_count(const rundel_t *ru, unsigned int nbr[RUNDEL_ST_NBR])
{
  unsigned int i;
  for(i=0; i<RUNDEL_ST_NBR; i++)
    nbr[i]=0;
  for(i=0; i<ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=ru->entries[i];
    if(entry->is_dir==0)
      nbr[(ru->time_recover==0 ? (entry->selected!=0 ? entry->forecast : RUNDEL_ST_PENDING) : entry->status)]++;
  }
}

unsigned int rundel_count_unverified(const rundel_t *ru)
{
  unsigned int i;
  unsigned int nbr=0;
  for(i=0; i<ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=ru->entries[i];
    if(entry->is_dir==0 && entry->status==RUNDEL_ST_RECOVERED && strcmp(rundel_confidence(entry), "high")!=0)
      nbr++;
  }
  return nbr;
}

/* ------------------------------------------------------------------ */
/* Names */

const char *rundel_status_name(const rundel_status_t status)
{
  switch(status)
  {
    case RUNDEL_ST_RECOVERED:		return "recovered";
    case RUNDEL_ST_PARTIAL:		return "partial";
    case RUNDEL_ST_FAILED:		return "failed";
    case RUNDEL_ST_UNRECOVERABLE:	return "unrecoverable";
    case RUNDEL_ST_DUPLICATE:		return "duplicate";
    default:				return "not_processed";
  }
}

const char *rundel_method_name(const rundel_method_t method)
{
  switch(method)
  {
    case RUNDEL_METHOD_EMPTY:		return "empty_file";
    case RUNDEL_METHOD_CHAIN:		return "fat_chain";
    case RUNDEL_METHOD_CONTIGUOUS:	return "contiguous";
    case RUNDEL_METHOD_SKIP_USED:	return "contiguous_skip_older_files";
    case RUNDEL_METHOD_ZERO_USED:	return "contiguous_zero_fill_reused";
    default:				return "none";
  }
}

const char *rundel_check_name(const rundel_check_t check)
{
  switch(check)
  {
    case RUNDEL_CHECK_HEADER:		return "header_ok";
    case RUNDEL_CHECK_STRUCTURE:	return "structure_ok";
    case RUNDEL_CHECK_MISMATCH:		return "mismatch";
    default:				return "not_checked";
  }
}

const char *rundel_result_name(const rundel_result_t result)
{
  switch(result)
  {
    case RUNDEL_OK:			return "completed";
    case RUNDEL_STOPPED:		return "interrupted";
    case RUNDEL_ERR_IO:			return "source_read_error";
    case RUNDEL_ERR_UNSUPPORTED:	return "unsupported_filesystem";
    case RUNDEL_ERR_INVALID:		return "invalid_boot_sector";
    case RUNDEL_ERR_NOSPACE:		return "destination_full";
    default:				return "destination_error";
  }
}

const char *rundel_confidence(const rundel_entry_t *entry)
{
  const rundel_status_t status=(entry->status==RUNDEL_ST_PENDING ? entry->forecast : entry->status);
  if(status==RUNDEL_ST_PARTIAL)
    return "low";
  if(status!=RUNDEL_ST_RECOVERED)
    return "none";
  if(entry->is_dir)
    return ((entry->warnings & (RUNDEL_W_DIR_INCOMPLETE|RUNDEL_W_PATH_UNCERTAIN|RUNDEL_W_READ_ERROR))!=0 ? "low" : "medium");
  if(entry->check==RUNDEL_CHECK_STRUCTURE || entry->method==RUNDEL_METHOD_CHAIN || entry->method==RUNDEL_METHOD_EMPTY)
    return "high";
  return "medium";
}

static const struct
{
  const char *code;
  const char *text;
} warnings_desc[RUNDEL_W_NBR]=
{
  { "invalid_entry",		"the directory entry is corrupted" },
  { "invalid_start_cluster",	"the start cluster is out of range" },
  { "invalid_size",		"the file size is bigger than the filesystem" },
  { "start_cluster_reused",	"the start cluster is now used by an existing file" },
  { "clusters_reused",		"some clusters are now used by existing files" },
  { "conflict",			"some clusters are also claimed by another deleted entry" },
  { "truncated",		"the end of the file is missing" },
  { "read_error",		"unreadable sectors have been replaced by zeros" },
  { "fat_mismatch",		"the two FATs disagree about some clusters" },
  { "invalid_chain",		"the FAT chain doesn't match" },
  { "assumed_contiguous",	"FAT chain is lost, the file is assumed to be contiguous" },
  { "content_mismatch",		"the content is damaged or doesn't match the file extension" },
  { "blank",			"the file only contains 0x00 or 0xFF" },
  { "path_uncertain",		"the original directory is uncertain" },
  { "invalid_date",		"no valid modification date" },
  { "write_error",		"the file can't be written to the destination" },
  { "directory_incomplete",	"other files may have been listed in this directory" },
  { "not_a_directory",		"the directory content has been overwritten" },
  { "still_exists",		"the same file still exists, it has been renamed or moved" },
  { "owner_unknown",		"existing files can't be all listed, the clusters may belong to one of them" }
};

const char *rundel_warning_code(const unsigned int bit)
{
  return (bit < RUNDEL_W_NBR ? warnings_desc[bit].code : "");
}

const char *rundel_warning_text(const unsigned int bit)
{
  return (bit < RUNDEL_W_NBR ? warnings_desc[bit].text : "");
}
