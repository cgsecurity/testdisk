/*

    File: rundel_dst.c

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
#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef __linux__
#include <dirent.h>
#include <limits.h>
#include <sys/sysmacros.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#endif
#include "types.h"
#include "common.h"
#include "log.h"
#include "rundel_dst.h"

#ifdef __linux__
#define DEVS_MAX 64

typedef struct
{
  dev_t devs[DEVS_MAX];
  unsigned int nbr;
  /* Files used by loop devices */
  struct stat files[DEVS_MAX];
  unsigned int files_nbr;
  int unknown;
} devs_t;

static int read_sysfs_line(const char *path, char *buffer, const int size)
{
  FILE *f=fopen(path, "r");
  if(f==NULL)
    return -1;
  if(fgets(buffer, size, f)==NULL)
  {
    fclose(f);
    return -1;
  }
  fclose(f);
  buffer[strcspn(buffer, "\n")]='\0';
  return 0;
}

static int read_sysfs_dev(const char *path, dev_t *dev)
{
  char buffer[64];
  unsigned int ma, mi;
  if(read_sysfs_line(path, buffer, sizeof(buffer))<0 || sscanf(buffer, "%u:%u", &ma, &mi)!=2)
    return -1;
  *dev=makedev(ma, mi);
  return 0;
}

static void add_filesystem(devs_t *devs, const dev_t dev);

/* Add a block device and everything it is made of: whole disk of a partition,
 * underlying devices for LVM, RAID, LUKS... and the file behind a loop device */
static void add_block_device(devs_t *devs, const dev_t dev, const int follow_loop)
{
  char path[PATH_MAX];
  char sys[PATH_MAX];
  char buffer[PATH_MAX];
  struct stat st;
  unsigned int i;
  dev_t other;
  for(i=0; i<devs->nbr; i++)
    if(devs->devs[i]==dev)
      return;
  if(devs->nbr==DEVS_MAX)
  {
    devs->unknown=1;
    return;
  }
  devs->devs[devs->nbr++]=dev;
  snprintf(path, sizeof(path), "/sys/dev/block/%u:%u", major(dev), minor(dev));
  if(realpath(path, sys)==NULL || strlen(sys) + 300 > sizeof(path))
  {
    devs->unknown=1;
    return;
  }
  snprintf(path, sizeof(path), "%.3700s/partition", sys);
  if(stat(path, &st)==0)
  {
    snprintf(path, sizeof(path), "%.3700s/../dev", sys);
    if(read_sysfs_dev(path, &other)==0)
      add_block_device(devs, other, follow_loop);
    else
      devs->unknown=1;
  }
  snprintf(path, sizeof(path), "%.3700s/loop/backing_file", sys);
  if(read_sysfs_line(path, buffer, sizeof(buffer))==0)
  {
    if(stat(buffer, &st)==0 && devs->files_nbr < DEVS_MAX)
    {
      devs->files[devs->files_nbr++]=st;
      if(follow_loop>0)
	add_filesystem(devs, st.st_dev);
    }
    else
      devs->unknown=1;
  }
  snprintf(path, sizeof(path), "%.3700s/slaves", sys);
  {
    DIR *dir=opendir(path);
    if(dir!=NULL)
    {
      const struct dirent *entry;
      while((entry=readdir(dir))!=NULL)
      {
	if(entry->d_name[0]=='.')
	  continue;
	snprintf(path, sizeof(path), "%.3700s/slaves/%.255s/dev", sys, entry->d_name);
	if(read_sysfs_dev(path, &other)==0)
	  add_block_device(devs, other, follow_loop);
	else
	  devs->unknown=1;
      }
      closedir(dir);
    }
  }
}

/* dev: st_dev of a file */
static void add_filesystem(devs_t *devs, const dev_t dev)
{
  char line[2*PATH_MAX];
  FILE *f;
  int found=0;
  if(major(dev)!=0)
  {
    add_block_device(devs, dev, 1);
    return;
  }
  /* btrfs, overlay, tmpfs, network filesystem... */
  f=fopen("/proc/self/mountinfo", "r");
  if(f==NULL)
  {
    devs->unknown=1;
    return;
  }
  while(found==0 && fgets(line, sizeof(line), f)!=NULL)
  {
    unsigned int ma, mi;
    char fstype[64];
    char source[PATH_MAX];
    const char *sep=strstr(line, " - ");
    if(sep==NULL || sscanf(line, "%*u %*u %u:%u", &ma, &mi)!=2 || makedev(ma, mi)!=dev ||
	sscanf(sep, " - %63s %4095s", fstype, source)!=2)
      continue;
    found=1;
    if(strcmp(fstype, "tmpfs")!=0 && strcmp(fstype, "ramfs")!=0)
    {
      struct stat st;
      /* A btrfs filesystem can use several devices */
      if(strncmp(source, "/dev/", 5)==0 && strcmp(fstype, "btrfs")!=0 &&
	  stat(source, &st)==0 && S_ISBLK(st.st_mode))
	add_block_device(devs, st.st_rdev, 1);
      else
	devs->unknown=1;
    }
  }
  fclose(f);
  if(found==0)
    devs->unknown=1;
}

static rundel_dst_t check_devices(const struct stat *st_src, const struct stat *st_dst)
{
  devs_t *src=(devs_t *)MALLOC(sizeof(*src));
  devs_t *dst=(devs_t *)MALLOC(sizeof(*dst));
  rundel_dst_t res=RUNDEL_DST_OK;
  unsigned int i,j;
  if(S_ISBLK(st_src->st_mode))
    add_block_device(src, st_src->st_rdev, 0);
  else
    src->files[src->files_nbr++]=*st_src;
  add_filesystem(dst, st_dst->st_dev);
  if(src->unknown!=0 || (dst->unknown!=0 && S_ISBLK(st_src->st_mode)))
    res=RUNDEL_DST_UNKNOWN;
  for(i=0; i<src->nbr; i++)
    for(j=0; j<dst->nbr; j++)
      if(src->devs[i]==dst->devs[j])
	res=RUNDEL_DST_SAME;
  for(i=0; i<src->files_nbr; i++)
    for(j=0; j<dst->files_nbr; j++)
      if(src->files[i].st_dev==dst->files[j].st_dev && src->files[i].st_ino==dst->files[j].st_ino)
	res=RUNDEL_DST_SAME;
  free(src);
  free(dst);
  return res;
}
#endif

rundel_dst_t rundel_dst_check(const char *source, const char *dst)
{
  struct stat st_src;
  struct stat st_dst;
  if(dst==NULL || dst[0]=='\0' || stat(dst, &st_dst)!=0 || !S_ISDIR(st_dst.st_mode))
    return RUNDEL_DST_ERROR;
  if(source==NULL)
    return RUNDEL_DST_UNKNOWN;
  if(stat(source, &st_src)!=0)
  {
    /* Windows raw device or set of image files, ie. disk.E* */
    if(source[0]=='\\' || strncmp(source, "/dev/", 5)==0)
      return RUNDEL_DST_UNKNOWN;
    return RUNDEL_DST_OK;
  }
#ifdef __linux__
  if(S_ISREG(st_src.st_mode) || S_ISBLK(st_src.st_mode))
    return check_devices(&st_src, &st_dst);
  return RUNDEL_DST_UNKNOWN;
#else
  if(S_ISREG(st_src.st_mode))
    return RUNDEL_DST_OK;
#if !defined(__MINGW32__) && !defined(DJGPP)
  if(st_src.st_rdev==st_dst.st_dev)
    return RUNDEL_DST_SAME;
#endif
  /* It may be another partition from the same disk */
  return RUNDEL_DST_UNKNOWN;
#endif
}
