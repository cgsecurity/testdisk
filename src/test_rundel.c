/*

    File: test_rundel.c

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
/* Automated tests for the recursive undelete, run by "make check".
 * Each test builds a synthetic FAT16 image, no external tool or media is needed. */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <locale.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include "types.h"
#include "common.h"
#include "hdaccess.h"
#include "fat_common.h"
#include "log.h"
#include "rundel.h"
#include "rundel_chk.h"
#include "rundel_dst.h"
#include "rundel_report.h"

#define SECTOR		512
#define SPC		4
#define CLUSTER		(SPC*SECTOR)
#define FAT_LEN		40
#define ROOT_ENTRIES	512
#define SECTORS		40000
#define ROOT_START	(1+2*FAT_LEN)
#define DATA_START	(ROOT_START+ROOT_ENTRIES*32/SECTOR)
#define LAST_CLUSTER	((SECTORS-DATA_START)/SPC+1)
#define IMAGE_SIZE	(SECTORS*SECTOR)

#define DATE(y,m,d)	((((y)-1980)<<9)|((m)<<5)|(d))
#define DATE_OLD	DATE(2020,1,10)
#define DATE_MID	DATE(2021,6,15)
#define DATE_NEW	DATE(2022,3,20)

static unsigned int nbr_checks=0;
static unsigned int nbr_errors=0;
static const char *test_name="";

#define CHECK(cond) do { nbr_checks++; if(!(cond)) { nbr_errors++; \
  printf("FAILED %s, line %d: %s\n", test_name, __LINE__, #cond); } } while(0)

/* ------------------------------------------------------------------ */
/* Synthetic image */

static unsigned char *image;
static char work_dir[256];

static unsigned char *cluster_ptr(const unsigned int cluster)
{
  return image + (size_t)(DATA_START + (cluster-2)*SPC)*SECTOR;
}

static void put16(unsigned char *p, const unsigned int value)
{
  p[0]=value&0xff;
  p[1]=(value>>8)&0xff;
}

static void put32(unsigned char *p, const unsigned int value)
{
  put16(p, value&0xffff);
  put16(p+2, value>>16);
}

static void set_fat(const unsigned int cluster, const unsigned int value)
{
  put16(image + SECTOR + 2*cluster, value);
  put16(image + (size_t)(1+FAT_LEN)*SECTOR + 2*cluster, value);
}

static void image_new(void)
{
  memset(image, 0, IMAGE_SIZE);
  memcpy(image, "\xeb\x3c\x90MSDOS5.0", 11);
  put16(image+0x0b, SECTOR);
  image[0x0d]=SPC;
  put16(image+0x0e, 1);
  image[0x10]=2;
  put16(image+0x11, ROOT_ENTRIES);
  put16(image+0x13, SECTORS);
  image[0x15]=0xf8;
  put16(image+0x16, FAT_LEN);
  put16(image+0x18, 63);
  put16(image+0x1a, 255);
  image[0x24]=0x80;
  image[0x26]=0x29;
  put32(image+0x27, 0x1234abcd);
  memcpy(image+0x2b, "RECOVERTESTFAT16   ", 19);
  image[0x1fe]=0x55;
  image[0x1ff]=0xaa;
  set_fat(0, 0xfff8);
  set_fat(1, 0xffff);
}

/* First free entry of a directory (0: root), only the first cluster is used */
static unsigned char *new_entry(const unsigned int dir)
{
  unsigned char *p=(dir==0 ? image + (size_t)ROOT_START*SECTOR : cluster_ptr(dir));
  while(p[0]!=0)
    p+=32;
  return p;
}

static unsigned char *add_raw(const unsigned int dir, const char *name83, const unsigned int attr, const unsigned int cluster, const unsigned int size, const unsigned int date, const int deleted)
{
  unsigned char *p=new_entry(dir);
  memcpy(p, name83, 11);
  p[0x0b]=attr;
  put16(p+0x0e, 0x6000);
  put16(p+0x10, date);
  put16(p+0x12, date);
  put16(p+0x16, 0x6000);	/* 12:00:00 */
  put16(p+0x18, date);
  put16(p+0x1a, cluster);
  put32(p+0x1c, size);
  if(deleted)
    p[0]=0xe5;
  return p;
}

/* Long filename, name must be ASCII or UTF-16 values */
static void add_lfn(const unsigned int dir, const uint16_t *name, const unsigned int len, const char *name83, const int deleted)
{
  static const unsigned int offsets[13]= { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
  const unsigned int slots=(len+12)/13;
  unsigned char sum=0;
  unsigned int i;
  for(i=0; i<11; i++)
    sum=((sum&1)<<7) + (sum>>1) + (unsigned char)name83[i];
  for(i=slots; i>0; i--)
  {
    unsigned char *p=new_entry(dir);
    unsigned int j;
    p[0]=(deleted ? 0xe5 : (i | (i==slots ? 0x40 : 0)));
    p[0x0b]=0x0f;
    p[0x0d]=sum;
    for(j=0; j<13; j++)
    {
      const unsigned int pos=(i-1)*13+j;
      put16(p+offsets[j], (pos<len ? name[pos] : (pos==len ? 0 : 0xffff)));
    }
  }
}

static void add_lfn_ascii(const unsigned int dir, const char *name, const char *name83, const int deleted)
{
  uint16_t tmp[256];
  unsigned int i;
  for(i=0; name[i]!='\0'; i++)
    tmp[i]=(unsigned char)name[i];
  add_lfn(dir, tmp, i, name83, deleted);
}

static void fill(unsigned char *data, const unsigned int size, unsigned int seed)
{
  unsigned int i;
  for(i=0; i<size; i++)
  {
    seed=seed*1103515245+12345;
    data[i]=(seed>>16)&0xff;
  }
}

/* Store data in the listed clusters, the list ends with 0 */
static void put_data(const unsigned int *clusters, const unsigned char *data, const unsigned int size, const int chained)
{
  unsigned int i;
  for(i=0; clusters[i]!=0; i++)
  {
    const unsigned int pos=i*CLUSTER;
    if(pos<size)
      memcpy(cluster_ptr(clusters[i]), data+pos, (size-pos<CLUSTER ? size-pos : CLUSTER));
    if(chained)
      set_fat(clusters[i], (clusters[i+1]!=0 ? clusters[i+1] : 0xffff));
  }
}

static void put_contiguous(const unsigned int cluster, const unsigned char *data, const unsigned int size)
{
  memcpy(cluster_ptr(cluster), data, size);
}

static void make_dir(const unsigned int parent, const unsigned int cluster, const char *name83, const int deleted)
{
  add_raw(parent, name83, ATTR_DIR, cluster, 0, DATE_MID, deleted);
  memset(cluster_ptr(cluster), 0, CLUSTER);
  add_raw(cluster, ".          ", ATTR_DIR, cluster, 0, DATE_MID, 0);
  add_raw(cluster, "..         ", ATTR_DIR, parent, 0, DATE_MID, 0);
  if(!deleted)
    set_fat(cluster, 0xffff);
}

/* ------------------------------------------------------------------ */
/* Run */

typedef struct
{
  disk_t *disk;
  rundel_t *ru;
  char image_name[512];
  char dst[512];
} run_t;

static uint64_t bad_offset=0;	/* unreadable sector */
static int (*real_pread)(disk_t *disk, void *buf, const unsigned int count, const uint64_t offset);

static int faulty_pread(disk_t *disk, void *buf, const unsigned int count, const uint64_t offset)
{
  if(offset <= bad_offset && bad_offset < offset + count)
    return -1;
  return real_pread(disk, buf, count, offset);
}

static int never_written(disk_t *disk, const void *buf, const unsigned int count, const uint64_t offset)
{
  (void)disk;
  (void)buf;
  (void)count;
  (void)offset;
  printf("FATAL: attempt to write to the source\n");
  exit(1);
}

static unsigned int run_nbr=0;

static void run_scan(run_t *run, rundel_progress_t progress, void *user)
{
  partition_t partition;
  FILE *f;
  run_nbr++;
  snprintf(run->image_name, sizeof(run->image_name), "%s/image%u.dd", work_dir, run_nbr);
  snprintf(run->dst, sizeof(run->dst), "%s/dst%u", work_dir, run_nbr);
  f=fopen(run->image_name, "wb");
  if(f==NULL || fwrite(image, 1, IMAGE_SIZE, f)!=IMAGE_SIZE || fclose(f)!=0 || mkdir(run->dst, 0755)!=0)
  {
    printf("FATAL: can't create %s\n", run->image_name);
    exit(1);
  }
  run->disk=file_test_availability(run->image_name, 0, TESTDISK_O_RDONLY);
  if(run->disk==NULL)
  {
    printf("FATAL: can't open %s\n", run->image_name);
    exit(1);
  }
  run->disk->pwrite=&never_written;
  if(bad_offset!=0)
  {
    real_pread=run->disk->pread;
    run->disk->pread=&faulty_pread;
  }
  memset(&partition, 0, sizeof(partition));
  partition.part_size=IMAGE_SIZE;
  run->ru=rundel_new(run->disk, &partition, progress, user);
  rundel_scan(run->ru);
}

static void run_all(run_t *run)
{
  run_scan(run, NULL, NULL);
  CHECK(run->ru->result==RUNDEL_OK);
  CHECK(rundel_open_session(run->ru, run->dst)==RUNDEL_OK);
  CHECK(rundel_recover(run->ru)==RUNDEL_OK);
  CHECK(rundel_report(run->ru)==0);
}

static void remove_tree(const char *path)
{
  struct stat st;
  if(lstat(path, &st)!=0)
    return;
  if(S_ISDIR(st.st_mode))
  {
    DIR *dir=opendir(path);
    const struct dirent *entry;
    while(dir!=NULL && (entry=readdir(dir))!=NULL)
    {
      char *child;
      if(strcmp(entry->d_name, ".")==0 || strcmp(entry->d_name, "..")==0)
	continue;
      child=(char *)MALLOC(strlen(path)+strlen(entry->d_name)+2);
      sprintf(child, "%s/%s", path, entry->d_name);
      remove_tree(child);
      free(child);
    }
    if(dir!=NULL)
      closedir(dir);
    rmdir(path);
  }
  else
    unlink(path);
}

static unsigned char *read_file(const char *filename, unsigned int *size)
{
  FILE *f=fopen(filename, "rb");
  unsigned char *data;
  if(f==NULL)
    return NULL;
  fseek(f, 0, SEEK_END);
  *size=ftell(f);
  rewind(f);
  data=(unsigned char *)MALLOC(*size+1);
  if(fread(data, 1, *size, f)!=*size)
  {
    free(data);
    data=NULL;
  }
  fclose(f);
  return data;
}

/* The source must never be modified */
static void run_end(run_t *run)
{
  unsigned int size;
  unsigned char *data=read_file(run->image_name, &size);
  CHECK(data!=NULL && size==IMAGE_SIZE && memcmp(data, image, IMAGE_SIZE)==0);
  free(data);
  rundel_free(run->ru);
  run->disk->clean(run->disk);
  remove_tree(run->image_name);
  remove_tree(run->dst);
  bad_offset=0;
}

/* nth entry with this path, starting from 0 */
static const rundel_entry_t *find_entry(const run_t *run, const char *path, unsigned int nth)
{
  static rundel_entry_t not_found;
  unsigned int i;
  for(i=0; i<run->ru->entries_nbr; i++)
    if(strcmp(run->ru->entries[i]->path, path)==0 && nth--==0)
      return run->ru->entries[i];
  printf("%s: %s not found\n", test_name, path);
  return &not_found;
}

static int is_output(const run_t *run, const rundel_entry_t *entry, const char *output, const unsigned char *expected, const unsigned int expected_size)
{
  char filename[2048];
  unsigned char *data;
  unsigned int size;
  int res;
  if(entry->output==NULL || strcmp(entry->output, output)!=0)
  {
    printf("%s: output is %s instead of %s\n", test_name, (entry->output==NULL ? "(null)" : entry->output), output);
    return 0;
  }
  snprintf(filename, sizeof(filename), "%s/%s", run->ru->session_dir, entry->output);
  data=read_file(filename, &size);
  res=(data!=NULL && size==expected_size && memcmp(data, expected, size)==0);
  free(data);
  return res;
}

static int session_exists(const run_t *run, const char *path)
{
  char filename[2048];
  struct stat st;
  snprintf(filename, sizeof(filename), "%s/%s", run->ru->session_dir, path);
  return (lstat(filename, &st)==0);
}

static int report_contains(const run_t *run, const char *name, const char *text)
{
  char filename[2048];
  unsigned char *data;
  unsigned int size;
  int res;
  snprintf(filename, sizeof(filename), "%s/%s", run->ru->session_dir, name);
  data=read_file(filename, &size);
  if(data==NULL)
    return 0;
  data[size]='\0';
  res=(strstr((const char *)data, text)!=NULL);
  free(data);
  return res;
}

/* ------------------------------------------------------------------ */
/* Tests */

static unsigned char data1[64*CLUSTER];
static unsigned char data2[64*CLUSTER];
static unsigned char data3[64*CLUSTER];

/* Deleted files in the root directory, several entries, metadata */
static void test_root(void)
{
  run_t run;
  const rundel_entry_t *entry;
  struct stat st;
  char filename[2048];
  const struct tm *tm_p;
  test_name="root";
  image_new();
  fill(data1, 5000, 1);
  fill(data2, 100, 2);
  fill(data3, 3*CLUSTER, 3);
  add_raw(0, "RECOVERTEST", ATTR_VOLUME, 0, 0, DATE_MID, 0);
  put_contiguous(10, data1, 5000);
  add_raw(0, "PHOTO1  BIN", ATTR_ARCH, 10, 5000, DATE_MID, 1);
  put_contiguous(20, data2, 100);
  add_raw(0, "NOTE    TXT", ATTR_ARCH|ATTR_RO, 20, 100, DATE_MID, 1);
  /* exact number of clusters */
  put_contiguous(30, data3, 3*CLUSTER);
  add_raw(0, "EXACT   BIN", ATTR_HIDDEN|ATTR_SYS, 30, 3*CLUSTER, DATE_MID, 1);
  run_all(&run);
  CHECK(run.ru->stats.found==3 && run.ru->stats.selected==3 && run.ru->stats.dirs==1);
  CHECK(run.ru->stats.by_status[RUNDEL_ST_RECOVERED]==3);
  entry=find_entry(&run, "/_HOTO1.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_RECOVERED && entry->method==RUNDEL_METHOD_CONTIGUOUS);
  CHECK((entry->warnings & RUNDEL_W_ASSUMED_CONTIGUOUS)!=0);
  CHECK(strcmp(rundel_confidence(entry), "medium")==0);
  CHECK(entry->entry_offset==(uint64_t)ROOT_START*SECTOR+32);
  CHECK(is_output(&run, entry, "recovered/_HOTO1.BIN", data1, 5000));
  snprintf(filename, sizeof(filename), "%s/recovered/_HOTO1.BIN", run.ru->session_dir);
  CHECK(stat(filename, &st)==0);
  tm_p=localtime(&st.st_mtime);
  CHECK(tm_p->tm_year==121 && tm_p->tm_mon==5 && tm_p->tm_mday==15 && tm_p->tm_hour==12 && tm_p->tm_min==0);
  entry=find_entry(&run, "/_OTE.TXT", 0);
  CHECK(is_output(&run, entry, "recovered/_OTE.TXT", data2, 100));
  snprintf(filename, sizeof(filename), "%s/recovered/_OTE.TXT", run.ru->session_dir);
  CHECK(stat(filename, &st)==0 && (st.st_mode & 0222)==0);
  entry=find_entry(&run, "/_XACT.BIN", 0);
  CHECK(is_output(&run, entry, "recovered/_XACT.BIN", data3, 3*CLUSTER));
  CHECK(report_contains(&run, "report.txt", "Recovered:                   3 (3 with a content that can't be verified)"));
  CHECK(report_contains(&run, "report.json", "\"original_path\": \"/_HOTO1.BIN\", \"recovered_path\": \"recovered/_HOTO1.BIN\""));
  CHECK(report_contains(&run, "report.json", "\"attributes\": \"-HS-\""));
  CHECK(report_contains(&run, "report.json", "\"volume_id\": \"1234-ABCD\""));
  CHECK(!session_exists(&run, ".recovering.tmp"));
  CHECK(!session_exists(&run, "partial"));
  run_end(&run);
}

/* Nested directories, empty directories, existing files are ignored */
static void test_nested(void)
{
  static const unsigned int live[]= { 110, 0 };
  run_t run;
  test_name="nested";
  image_new();
  fill(data1, 3000, 1);
  fill(data2, 3000, 2);
  fill(data3, 3000, 3);
  make_dir(0, 100, "DCIM       ", 0);
  make_dir(100, 101, "100CANON   ", 0);
  make_dir(101, 102, "SUB        ", 0);
  make_dir(0, 103, "EMPTY      ", 0);
  make_dir(0, 104, "EMPTYDEL   ", 1);
  add_raw(100, "LIVE    BIN", ATTR_ARCH, 110, 1000, DATE_OLD, 0);
  put_data(live, data3, 1000, 1);
  put_contiguous(120, data1, 3000);
  add_raw(101, "A       BIN", ATTR_ARCH, 120, 3000, DATE_MID, 1);
  put_contiguous(130, data2, 3000);
  add_raw(102, "B       BIN", ATTR_ARCH, 130, 3000, DATE_MID, 1);
  put_contiguous(140, data3, 3000);
  add_raw(102, "C       BIN", ATTR_ARCH, 140, 3000, DATE_MID, 1);
  run_all(&run);
  CHECK(run.ru->stats.found==3 && run.ru->stats.files_live==1);
  CHECK(run.ru->stats.dirs==6 && run.ru->stats.dirs_deleted==1 && run.ru->stats.dirs_errors==0);
  CHECK(is_output(&run, find_entry(&run, "/DCIM/100CANON/_.BIN", 0), "recovered/DCIM/100CANON/_.BIN", data1, 3000));
  CHECK(is_output(&run, find_entry(&run, "/DCIM/100CANON/SUB/_.BIN", 0), "recovered/DCIM/100CANON/SUB/_.BIN", data2, 3000));
  /* same name after the loss of the first character */
  CHECK(is_output(&run, find_entry(&run, "/DCIM/100CANON/SUB/_.BIN", 1), "recovered/DCIM/100CANON/SUB/__dup1.BIN", data3, 3000));
  CHECK(session_exists(&run, "recovered/_MPTYDEL"));
  CHECK(!session_exists(&run, "recovered/DCIM/LIVE.BIN"));
  run_end(&run);
}

/* Deleted directories: files not marked as deleted, nested, two clusters, overwritten, reused */
static void test_deleted_dirs(void)
{
  static const unsigned int live[]= { 221, 0 };
  run_t run;
  unsigned int i;
  unsigned int ok=0;
  test_name="deleted directories";
  image_new();
  fill(data1, 3000, 1);
  /* 62 entries in the first cluster, 8 in the following one */
  make_dir(0, 200, "BIGDIR     ", 1);
  for(i=0; i<70; i++)
  {
    char name[12];
    snprintf(name, sizeof(name), "F%02u     BIN", i);
    if(i==62)
      memset(cluster_ptr(201), 0, CLUSTER);
    if(i<62)
      add_raw(200, name, ATTR_ARCH, 300+i, 500+i, DATE_MID, 0);
    else
      add_raw(201, name, ATTR_ARCH, 300+i, 500+i, DATE_MID, 0);
    fill(cluster_ptr(300+i), 500+i, 1000+i);
  }
  /* nested deleted directory */
  make_dir(200, 210, "IGNORED    ", 1);	/* no more free entry: goes to 201 */
  make_dir(0, 211, "OUTER      ", 1);
  make_dir(211, 212, "INNER      ", 1);
  put_contiguous(400, data1, 3000);
  add_raw(212, "DEEP    BIN", ATTR_ARCH, 400, 3000, DATE_MID, 1);
  /* the cluster is now used by another directory */
  make_dir(0, 220, "NEWDIR     ", 0);
  add_raw(220, "LIVE    BIN", ATTR_ARCH, 221, 1000, DATE_MID, 0);
  put_data(live, data1, 1000, 1);
  add_raw(0, "OLDDIR     ", ATTR_DIR, 220, 0, DATE_OLD, 1);
  /* the cluster has been overwritten by a file that has been deleted */
  fill(cluster_ptr(230), CLUSTER, 5);
  add_raw(0, "LOSTDIR    ", ATTR_DIR, 230, 0, DATE_OLD, 1);
  run_all(&run);
  for(i=0; i<70; i++)
  {
    char path[64];
    char output[64];
    unsigned char expected[1000];
    snprintf(path, sizeof(path), "/_IGDIR/F%02u.BIN", i);
    snprintf(output, sizeof(output), "recovered/_IGDIR/F%02u.BIN", i);
    fill(expected, 500+i, 1000+i);
    if(is_output(&run, find_entry(&run, path, 0), output, expected, 500+i))
      ok++;
  }
  CHECK(ok==70);
  CHECK(is_output(&run, find_entry(&run, "/_UTER/_NNER/_EEP.BIN", 0), "recovered/_UTER/_NNER/_EEP.BIN", data1, 3000));
  CHECK(find_entry(&run, "/_UTER/_NNER/_EEP.BIN", 0)->deleted_parent==1);
  CHECK(find_entry(&run, "/_LDDIR", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  CHECK((find_entry(&run, "/_LDDIR", 0)->warnings & RUNDEL_W_START_REUSED)!=0);
  CHECK((find_entry(&run, "/_OSTDIR", 0)->warnings & RUNDEL_W_NOT_A_DIR)!=0);
  /* the existing file isn't reported as deleted */
  CHECK(run.ru->stats.found==71);
  CHECK(!session_exists(&run, "recovered/_LDDIR"));
  run_end(&run);
}

/* "." and ".." are used to identify a deleted directory */
static void test_dir_identity(void)
{
  run_t run;
  const rundel_entry_t *entry;
  test_name="directory identity";
  image_new();
  fill(data1, 1000, 1);
  put_contiguous(300, data1, 1000);
  /* "." is another directory */
  make_dir(0, 200, "MOVED      ", 1);
  add_raw(200, "A       BIN", ATTR_ARCH, 300, 1000, DATE_MID, 1);
  put16(cluster_ptr(200)+0x1a, 999);
  /* This cluster has been used by two directories, ".." is the second parent */
  make_dir(0, 210, "PARENT1    ", 0);
  make_dir(0, 211, "PARENT2    ", 0);
  add_raw(210, "XSUB       ", ATTR_DIR, 212, 0, DATE_OLD, 1);
  make_dir(211, 212, "YSUB       ", 1);
  add_raw(212, "B       BIN", ATTR_ARCH, 300, 1000, DATE_MID, 1);
  /* Unknown parent */
  make_dir(210, 213, "ZSUB       ", 1);
  put16(cluster_ptr(213)+32+0x1a, 888);
  put_contiguous(310, data1, 1000);
  add_raw(213, "C       BIN", ATTR_ARCH, 310, 1000, DATE_MID, 1);
  run_all(&run);
  CHECK(run.ru->stats.found==2);
  CHECK((find_entry(&run, "/_OVED", 0)->warnings & RUNDEL_W_NOT_A_DIR)!=0);
  CHECK(find_entry(&run, "/PARENT1/_SUB", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  entry=find_entry(&run, "/PARENT2/_SUB/_.BIN", 0);
  CHECK((entry->warnings & RUNDEL_W_PATH_UNCERTAIN)==0);
  CHECK(is_output(&run, entry, "recovered/PARENT2/_SUB/_.BIN", data1, 1000));
  entry=find_entry(&run, "/PARENT1/_SUB/_.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_RECOVERED && (entry->warnings & RUNDEL_W_PATH_UNCERTAIN)!=0);
  run_end(&run);
}

/* FAT chain not released, contiguous or not */
static void test_chain(void)
{
  static const unsigned int chain[]= { 500, 510, 505, 0 };
  static const unsigned int too_short[]= { 520, 521, 0 };
  static const unsigned int too_long[]= { 530, 531, 532, 0 };
  run_t run;
  const rundel_entry_t *entry;
  test_name="chain";
  image_new();
  fill(data1, 6000, 1);
  put_data(chain, data1, 6000, 1);
  add_raw(0, "CHAIN   BIN", ATTR_ARCH, 500, 6000, DATE_MID, 1);
  put_data(too_short, data1, 4000, 1);
  add_raw(0, "SHORT   BIN", ATTR_ARCH, 520, 6000, DATE_MID, 1);
  put_data(too_long, data1, 6000, 1);
  add_raw(0, "LONG    BIN", ATTR_ARCH, 530, 1000, DATE_MID, 1);
  /* loop */
  set_fat(540, 541);
  set_fat(541, 540);
  add_raw(0, "LOOP    BIN", ATTR_ARCH, 540, 6000, DATE_MID, 1);
  run_all(&run);
  entry=find_entry(&run, "/_HAIN.BIN", 0);
  CHECK(entry->method==RUNDEL_METHOD_CHAIN && entry->status==RUNDEL_ST_RECOVERED);
  CHECK(strcmp(rundel_confidence(entry), "high")==0);
  CHECK(is_output(&run, entry, "recovered/_HAIN.BIN", data1, 6000));
  CHECK(find_entry(&run, "/_HORT.BIN", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  CHECK(find_entry(&run, "/_ONG.BIN", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  CHECK((find_entry(&run, "/_OOP.BIN", 0)->warnings & RUNDEL_W_BAD_CHAIN)!=0);
  run_end(&run);
}

/* Fragmented and overwritten files */
static void test_reused(void)
{
  static const unsigned int frag[]= { 20, 21, 24, 0 };
  static const unsigned int older[]= { 22, 23, 0 };
  static const unsigned int newer[]= { 61, 0 };
  static const unsigned int start_reused[]= { 40, 50, 0 };
  static const unsigned int renamed[]= { 80, 0 };
  run_t run;
  const rundel_entry_t *entry;
  unsigned char expected[6000];
  test_name="reused";
  image_new();
  fill(data1, 6000, 1);
  fill(data2, 6000, 2);
  /* written around an older file */
  put_data(older, data2, 4000, 1);
  add_raw(0, "OLDER   BIN", ATTR_ARCH, 22, 4000, DATE_OLD, 0);
  put_data(frag, data1, 6000, 0);
  add_raw(0, "FRAG    BIN", ATTR_ARCH, 20, 6000, DATE_MID, 1);
  /* second cluster overwritten by a more recent file */
  put_contiguous(60, data1, 6000);
  add_raw(0, "HOLE    BIN", ATTR_ARCH, 60, 6000, DATE_MID, 1);
  put_data(newer, data2, 2000, 1);
  add_raw(0, "NEWER   BIN", ATTR_ARCH, 61, 2000, DATE_NEW, 0);
  /* first cluster overwritten */
  add_raw(0, "START   BIN", ATTR_ARCH, 40, 6000, DATE_MID, 1);
  put_data(start_reused, data2, 4000, 1);
  add_raw(0, "REUSE   BIN", ATTR_ARCH, 40, 4000, DATE_NEW, 0);
  /* a renamed file leaves a deleted entry */
  put_data(renamed, data1, 1000, 1);
  add_raw(0, "OLDNAME BIN", ATTR_ARCH, 80, 1000, DATE_MID, 1);
  add_raw(0, "NEWNAME BIN", ATTR_ARCH, 80, 1000, DATE_MID, 0);
  run_all(&run);
  entry=find_entry(&run, "/_RAG.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && entry->method==RUNDEL_METHOD_SKIP_USED);
  CHECK(is_output(&run, entry, "partial/_RAG.BIN", data1, 6000));
  entry=find_entry(&run, "/_OLE.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && entry->method==RUNDEL_METHOD_ZERO_USED);
  CHECK(entry->missing_size==CLUSTER && entry->related!=NULL && strcmp(entry->related, "/NEWER.BIN")==0);
  memcpy(expected, data1, 6000);
  memset(expected+CLUSTER, 0, CLUSTER);
  CHECK(is_output(&run, entry, "partial/_OLE.BIN", expected, 6000));
  /* data from an existing file must never be saved as a deleted file */
  entry=find_entry(&run, "/_TART.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_UNRECOVERABLE && entry->output==NULL);
  CHECK((entry->warnings & RUNDEL_W_START_REUSED)!=0 && (entry->warnings & RUNDEL_W_STILL_EXISTS)==0);
  entry=find_entry(&run, "/_LDNAME.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_UNRECOVERABLE && (entry->warnings & RUNDEL_W_STILL_EXISTS)!=0);
  CHECK(!session_exists(&run, "recovered"));
  run_end(&run);
}

/* Deleted files sharing clusters */
static void test_conflict(void)
{
  run_t run;
  const rundel_entry_t *entry;
  test_name="conflict";
  image_new();
  fill(data1, 6000, 1);
  put_contiguous(20, data1, 6000);
  add_raw(0, "FIRST   BIN", ATTR_ARCH, 20, 6000, DATE_OLD, 1);
  add_raw(0, "SECOND  BIN", ATTR_ARCH, 22, 1000, DATE_NEW, 1);
  /* Same file, renamed before being deleted: recovered only once, using the best name */
  put_contiguous(30, data1, 3000);
  add_raw(0, "SAME    BIN", ATTR_ARCH, 30, 3000, DATE_MID, 1);
  add_lfn_ascii(0, "Same with a long name.bin", "SAMEWI~1BIN", 1);
  add_raw(0, "SAMEWI~1BIN", ATTR_ARCH, 30, 3000, DATE_MID, 1);
  run_all(&run);
  entry=find_entry(&run, "/_IRST.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && (entry->warnings & RUNDEL_W_CONFLICT)!=0);
  entry=find_entry(&run, "/_ECOND.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && (entry->warnings & RUNDEL_W_CONFLICT)!=0);
  CHECK(entry->related!=NULL && strcmp(entry->related, "/_IRST.BIN")==0);
  CHECK(find_entry(&run, "/_AME.BIN", 0)->status==RUNDEL_ST_DUPLICATE);
  entry=find_entry(&run, "/Same with a long name.bin", 0);
  CHECK(entry->status==RUNDEL_ST_RECOVERED);
  CHECK(is_output(&run, entry, "recovered/Same with a long name.bin", data1, 3000));
  run_end(&run);
}

/* Corrupted entries */
static void test_corrupted(void)
{
  run_t run;
  const rundel_entry_t *entry;
  unsigned char *p;
  unsigned int i;
  test_name="corrupted";
  image_new();
  fill(data1, 6000, 1);
  add_raw(0, "BADCLUS BIN", ATTR_ARCH, 60000, 5000, DATE_MID, 1);
  add_raw(0, "CLUST1  BIN", ATTR_ARCH, 1, 5000, DATE_MID, 1);
  add_raw(0, "TOOBIG  BIN", ATTR_ARCH, 20, 0xfffffff0, DATE_MID, 1);
  /* end of the volume */
  put_contiguous(LAST_CLUSTER, data1, CLUSTER);
  add_raw(0, "ATEND   BIN", ATTR_ARCH, LAST_CLUSTER, 5000, DATE_MID, 1);
  add_raw(0, "BADATTR BIN", 0xe5, 30, 1000, DATE_MID, 1);
  put_contiguous(40, data1, 1000);
  add_raw(0, "NODATE  BIN", ATTR_ARCH, 40, 1000, 0, 1);
  add_raw(0, "BADDIR     ", ATTR_DIR, 60000, 0, DATE_MID, 1);
  /* entry filled with 0xe5 */
  p=new_entry(0);
  memset(p, 0xe5, 32);
  /* A lot of deleted slots with the same checksum */
  for(i=0; i<100; i++)
  {
    p=new_entry(0);
    memset(p, 'A', 32);
    p[0]=0xe5;
    p[0x0b]=0x0f;
    p[0x0d]=0x42;
  }
  put_contiguous(50, data1, 1000);
  add_raw(0, "AFTERLFNBIN", ATTR_ARCH, 50, 1000, DATE_MID, 1);
  run_all(&run);
  CHECK((find_entry(&run, "/_ADCLUS.BIN", 0)->warnings & RUNDEL_W_BAD_START)!=0);
  CHECK((find_entry(&run, "/_LUST1.BIN", 0)->warnings & RUNDEL_W_BAD_START)!=0);
  CHECK((find_entry(&run, "/_OOBIG.BIN", 0)->warnings & RUNDEL_W_BAD_SIZE)!=0);
  CHECK((find_entry(&run, "/_ADATTR.BIN", 0)->warnings & RUNDEL_W_INVALID_ENTRY)!=0);
  CHECK(find_entry(&run, "/_ADATTR.BIN", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  CHECK(find_entry(&run, "/_ADDIR", 0)->status==RUNDEL_ST_UNRECOVERABLE);
  /* Truncated but nothing is read after the end of the filesystem */
  entry=find_entry(&run, "/_TEND.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && (entry->warnings & RUNDEL_W_TRUNCATED)!=0);
  CHECK(entry->missing_size==5000-CLUSTER);
  CHECK(is_output(&run, entry, "partial/_TEND.BIN", data1, CLUSTER));
  entry=find_entry(&run, "/_ODATE.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_RECOVERED && (entry->warnings & RUNDEL_W_BAD_DATE)!=0);
  CHECK(is_output(&run, find_entry(&run, "/_FTERLFN.BIN", 0), "recovered/_FTERLFN.BIN", data1, 1000));
  run_end(&run);
}

/* Filenames */
static void test_names(void)
{
  /* The low bytes of the last characters of evil are "/../" */
  static const uint16_t evil[]= { '.', '.', 0xd82f, 'x', 0xd82f, '.', '.', 0xd82f, 'y' };
  static const uint16_t accents[]= { 'F', 0xe9, 'l', 'i', 'c', 0xed, 'a', ' ', 0x65e5, '.', 'j', 'p', 'e' };
  uint16_t longname[255];
  run_t run;
  unsigned int i;
  unsigned int files=0;
  test_name="names";
  image_new();
  fill(data1, 1000, 1);
  for(i=0; i<6; i++)
    put_contiguous(20+i, data1, 1000);
  /* The first character must match, otherwise the long filename is ignored */
  add_lfn(0, evil, 9, ".VIL       ", 1);
  add_raw(0, ".VIL       ", ATTR_ARCH, 20, 1000, DATE_MID, 1);
  add_lfn_ascii(0, "..", ".OTDOT     ", 1);
  add_raw(0, ".OTDOT     ", ATTR_ARCH, 21, 1000, DATE_MID, 1);
  /* dir_fat_aux() doesn't use UTF-8 anymore in a directory after an invalid character */
  make_dir(0, 27, "UTF8       ", 0);
  add_lfn(27, accents, 13, "FLICA   JPE", 1);
  add_raw(27, "FLICA   JPE", ATTR_ARCH, 22, 1000, DATE_MID, 1);
  /* 255 characters, 765 bytes in UTF-8 */
  for(i=0; i<255; i++)
    longname[i]=0x65e5;
  longname[0]='L';
  longname[251]='.';
  longname[252]='b';
  longname[253]='i';
  longname[254]='n';
  add_lfn(0, longname, 255, "LONG~1  BIN", 1);
  add_raw(0, "LONG~1  BIN", ATTR_ARCH, 23, 1000, DATE_MID, 1);
  /* file and directory using the same name */
  add_raw(0, "XTWICE     ", ATTR_ARCH, 24, 1000, DATE_MID, 1);
  make_dir(0, 26, "YTWICE     ", 1);
  add_raw(26, "INSIDE  BIN", ATTR_ARCH, 25, 1000, DATE_MID, 1);
  run_all(&run);
  CHECK(run.ru->stats.found==6);
  for(i=0; i<run.ru->entries_nbr; i++)
  {
    const rundel_entry_t *entry=run.ru->entries[i];
    if(entry->is_dir)
      continue;
    CHECK(strstr(entry->path, "/../")==NULL && strcmp(entry->name, "..")!=0);
    CHECK(entry->output!=NULL && session_exists(&run, entry->output));
    if(entry->output!=NULL && session_exists(&run, entry->output))
      files++;
  }
  CHECK(files==6);
  CHECK(find_entry(&run, "/.._x_.._y", 0)->cluster==20 || MB_CUR_MAX==1);
  CHECK(find_entry(&run, "/_.", 0)->cluster==21);
  CHECK(session_exists(&run, "partial/UTF8/F\xc3\xa9lic\xc3\xad" "a \xe6\x97\xa5.jpe") || MB_CUR_MAX==1);
  CHECK(session_exists(&run, "recovered/_TWICE"));
  run_end(&run);
}

/* FAT copies, one of them is damaged */
static void test_fat_mismatch(void)
{
  static const unsigned int live[]= { 30, 0 };
  run_t run;
  test_name="FAT mismatch";
  image_new();
  fill(data1, 3000, 1);
  put_contiguous(20, data1, 3000);
  add_raw(0, "A       BIN", ATTR_ARCH, 20, 3000, DATE_MID, 1);
  put_data(live, data1, 1000, 1);
  add_raw(0, "LIVE    BIN", ATTR_ARCH, 30, 1000, DATE_MID, 0);
  put16(image + (size_t)(1+FAT_LEN)*SECTOR + 2*21, 0xffff);
  run_all(&run);
  CHECK(run.ru->fat_mismatch==1);
  CHECK(find_entry(&run, "/_.BIN", 0)->status==RUNDEL_ST_PARTIAL);
  CHECK((find_entry(&run, "/_.BIN", 0)->warnings & RUNDEL_W_FAT_MISMATCH)!=0);
  run_end(&run);
}

/* Unreadable sectors: file, FAT, directory */
static void test_read_errors(void)
{
  static const unsigned int live[]= { 30, 0 };
  run_t run;
  const rundel_entry_t *entry;
  unsigned char expected[6000];
  test_name="read errors";
  image_new();
  fill(data1, 6000, 1);
  put_contiguous(20, data1, 6000);
  add_raw(0, "A       BIN", ATTR_ARCH, 20, 6000, DATE_MID, 1);
  put_data(live, data1, 1000, 1);
  add_raw(0, "LIVE    BIN", ATTR_ARCH, 30, 1000, DATE_MID, 0);
  bad_offset=(uint64_t)(DATA_START + (21-2)*SPC + 1)*SECTOR + 100;
  run_all(&run);
  entry=find_entry(&run, "/_.BIN", 0);
  CHECK(entry->status==RUNDEL_ST_PARTIAL && (entry->warnings & RUNDEL_W_READ_ERROR)!=0);
  CHECK(entry->missing_size==SECTOR);
  memcpy(expected, data1, 6000);
  memset(expected+CLUSTER+SECTOR, 0, SECTOR);
  CHECK(is_output(&run, entry, "partial/_.BIN", expected, 6000));
  run_end(&run);
  /* First FAT: the second one is used */
  bad_offset=SECTOR;
  run_all(&run);
  CHECK(find_entry(&run, "/_.BIN", 0)->status==RUNDEL_ST_RECOVERED);
  CHECK(run.ru->stats.files_live==1);
  run_end(&run);
  /* Single sector file: nothing can be saved */
  image_new();
  put_contiguous(20, data1, 500);
  add_raw(0, "A       BIN", ATTR_ARCH, 20, 500, DATE_MID, 1);
  bad_offset=(uint64_t)(DATA_START + (20-2)*SPC)*SECTOR;
  run_all(&run);
  CHECK(find_entry(&run, "/_.BIN", 0)->status==RUNDEL_ST_FAILED);
  CHECK(find_entry(&run, "/_.BIN", 0)->output==NULL && !session_exists(&run, ".recovering.tmp"));
  run_end(&run);
  /* The listing goes on after an unreadable directory sector */
  image_new();
  for(expected[0]=0; expected[0]<40; expected[0]++)
  {
    char name[12];
    snprintf(name, sizeof(name), "X%02u     BIN", expected[0]);
    put_contiguous(20+expected[0], data1, 500);
    add_raw(0, name, ATTR_ARCH, 20+expected[0], 500, DATE_MID, 1);
  }
  bad_offset=(uint64_t)(ROOT_START+1)*SECTOR;
  run_all(&run);
  CHECK(run.ru->stats.found==24 && run.ru->stats.dirs_errors>0);
  run_end(&run);
}

static int stop_after(void *user, const rundel_phase_t phase, const rundel_stats_t *stats, const char *path)
{
  (void)path;
  return (phase==RUNDEL_PHASE_RECOVER && stats->bytes_done > *(const uint64_t *)user);
}

static int stop_scan(void *user, const rundel_phase_t phase, const rundel_stats_t *stats, const char *path)
{
  (void)user;
  (void)stats;
  (void)path;
  return (phase==RUNDEL_PHASE_SCAN);
}

/* Large file and interruption */
static void test_large_and_stop(void)
{
  const unsigned int size=9*1024*1024+123;
  uint64_t limit=(uint64_t)4*1024*1024;
  unsigned char *big=(unsigned char *)MALLOC(size);
  run_t run;
  char first_session[2048];
  test_name="large file";
  image_new();
  fill(big, size, 7);
  fill(data1, 3000, 1);
  put_contiguous(20, data1, 3000);
  add_raw(0, "A       BIN", ATTR_ARCH, 20, 3000, DATE_MID, 1);
  put_contiguous(100, big, size);
  add_raw(0, "BIG     BIN", ATTR_ARCH, 100, size, DATE_MID, 1);
  put_contiguous(30, data1, 3000);
  add_raw(0, "C       BIN", ATTR_ARCH, 30, 3000, DATE_MID, 1);
  run_all(&run);
  CHECK(is_output(&run, find_entry(&run, "/_IG.BIN", 0), "recovered/_IG.BIN", big, size));
  run_end(&run);
  test_name="interrupted";
  run_scan(&run, &stop_after, &limit);
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(rundel_recover(run.ru)==RUNDEL_STOPPED);
  CHECK(rundel_report(run.ru)==0);
  CHECK(is_output(&run, find_entry(&run, "/_.BIN", 0), "recovered/_.BIN", data1, 3000));
  CHECK(find_entry(&run, "/_IG.BIN", 0)->status==RUNDEL_ST_PENDING);
  CHECK(find_entry(&run, "/_.BIN", 1)->status==RUNDEL_ST_PENDING);
  CHECK(!session_exists(&run, "recovered/_IG.BIN") && !session_exists(&run, ".recovering.tmp"));
  CHECK(report_contains(&run, "report.json", "\"result\": \"interrupted\""));
  CHECK(report_contains(&run, "report.json", "\"not_processed\": 2"));
  /* A new recovery never touches the files from the previous one */
  snprintf(first_session, sizeof(first_session), "%s", run.ru->session_dir);
  limit=(uint64_t)1<<40;
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(strcmp(first_session, run.ru->session_dir)!=0);
  CHECK(rundel_recover(run.ru)==RUNDEL_OK);
  CHECK(run.ru->stats.by_status[RUNDEL_ST_RECOVERED]==3);
  CHECK(is_output(&run, find_entry(&run, "/_IG.BIN", 0), "recovered/_IG.BIN", big, size));
  run_end(&run);
  /* Without a full scan, clusters in use are unknown: nothing is recovered */
  make_dir(0, 5000, "DIR        ", 0);
  run_scan(&run, &stop_scan, NULL);
  CHECK(run.ru->result==RUNDEL_STOPPED);
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(rundel_recover(run.ru)==RUNDEL_STOPPED);
  CHECK(!session_exists(&run, "recovered") && !session_exists(&run, "partial"));
  run_end(&run);
  free(big);
}

/* Extensions, 0-byte files, blank files */
static void test_selection(void)
{
  run_t run;
  test_name="selection";
  image_new();
  fill(data1, 3000, 1);
  put_contiguous(20, data1, 3000);
  add_raw(0, "A       BIN", ATTR_ARCH, 20, 3000, DATE_MID, 1);
  put_contiguous(30, data1, 3000);
  add_raw(0, "B       TXT", ATTR_ARCH, 30, 3000, DATE_MID, 1);
  put_contiguous(40, data1, 3000);
  add_raw(0, "NOEXT      ", ATTR_ARCH, 40, 3000, DATE_MID, 1);
  /* erased by the card controller */
  add_raw(0, "BLANK   DAT", ATTR_ARCH, 50, 3000, DATE_MID, 1);
  add_lfn_ascii(0, "empty file.txt", "EMPTYF~1TXT", 1);
  add_raw(0, "EMPTYF~1TXT", ATTR_ARCH, 0, 0, DATE_MID, 1);
  run_scan(&run, NULL, NULL);
  CHECK(run.ru->stats.selected==5);
  CHECK(rundel_select(run.ru, "jpg")==0);
  CHECK(rundel_select(run.ru, "bi")==0);
  CHECK(rundel_select(run.ru, " .TXT;*.bin")==3);
  /* preview: only the report */
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(rundel_report(run.ru)==0);
  CHECK(report_contains(&run, "report.json", "\"mode\": \"preview\""));
  CHECK(report_contains(&run, "report.json", "\"recoverable\": 3"));
  CHECK(!report_contains(&run, "report.json", "\"status\": \"recovered\""));
  CHECK(report_contains(&run, "report.txt", "nothing has been recovered"));
  CHECK(!session_exists(&run, "recovered"));
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(rundel_recover(run.ru)==RUNDEL_OK);
  CHECK(session_exists(&run, "recovered/_.BIN") && session_exists(&run, "recovered/_.TXT"));
  CHECK(is_output(&run, find_entry(&run, "/empty file.txt", 0), "recovered/empty file.txt", data1, 0));
  CHECK(!session_exists(&run, "recovered/_OEXT"));
  CHECK(rundel_select(run.ru, NULL)==5);
  CHECK(rundel_open_session(run.ru, run.dst)==RUNDEL_OK);
  CHECK(rundel_recover(run.ru)==RUNDEL_OK);
  CHECK(find_entry(&run, "/_LANK.DAT", 0)->status==RUNDEL_ST_PARTIAL);
  CHECK((find_entry(&run, "/_LANK.DAT", 0)->warnings & RUNDEL_W_BLANK)!=0);
  run_end(&run);
}

/* Not a FAT16 filesystem */
static void test_unsupported(void)
{
  run_t run;
  test_name="unsupported";
  image_new();
  image[0x1fe]=0;
  run_scan(&run, NULL, NULL);
  CHECK(run.ru->result==RUNDEL_ERR_INVALID);
  run_end(&run);
  /* FAT12: less than 4085 clusters */
  image_new();
  image[0x0d]=16;
  run_scan(&run, NULL, NULL);
  CHECK(run.ru->result==RUNDEL_ERR_UNSUPPORTED);
  run_end(&run);
  image_new();
  put16(image+0x16, 0);
  run_scan(&run, NULL, NULL);
  CHECK(run.ru->result==RUNDEL_ERR_UNSUPPORTED);
  run_end(&run);
  /* FAT too small for the number of clusters */
  image_new();
  put16(image+0x16, 10);
  run_scan(&run, NULL, NULL);
  CHECK(run.ru->result==RUNDEL_ERR_INVALID);
  CHECK(rundel_recover(run.ru)==RUNDEL_ERR_INVALID);
  run_end(&run);
}

/* Destination */
static void test_destination(void)
{
  run_t run;
  test_name="destination";
  image_new();
  run_scan(&run, NULL, NULL);
  CHECK(rundel_dst_check(run.image_name, run.dst)==RUNDEL_DST_OK);
  CHECK(rundel_dst_check(run.image_name, "")==RUNDEL_DST_ERROR);
  CHECK(rundel_dst_check(run.image_name, "/nonexistent/directory")==RUNDEL_DST_ERROR);
  CHECK(rundel_dst_check(run.image_name, run.image_name)==RUNDEL_DST_ERROR);
  CHECK(rundel_dst_check("/dev/nonexistent", run.dst)==RUNDEL_DST_UNKNOWN);
  CHECK(rundel_open_session(run.ru, "/nonexistent/directory")==RUNDEL_ERR_DST);
  CHECK(rundel_recover(run.ru)==RUNDEL_ERR_DST);
#ifdef __linux__
  {
    /* If the test is stored on a disk, this disk can't be used as a source */
    struct stat st;
    char device[64];
    if(stat(run.dst, &st)==0 && (st.st_dev>>8)!=0)
    {
      char link[256];
      ssize_t len;
      snprintf(device, sizeof(device), "/sys/dev/block/%u:%u",
	  (unsigned int)((st.st_dev>>8)&0xfff), (unsigned int)((st.st_dev&0xff)|((st.st_dev>>12)&0xfff00)));
      len=readlink(device, link, sizeof(link)-1);
      if(len>0)
      {
	const char *name;
	link[len]='\0';
	name=strrchr(link, '/');
	snprintf(device, sizeof(device), "/dev/%.50s", (name==NULL ? link : name+1));
	if(access(device, F_OK)==0)
	  CHECK(rundel_dst_check(device, run.dst)==RUNDEL_DST_SAME);
      }
    }
  }
#endif
  run_end(&run);
}

static rundel_check_t check_buffer(const unsigned char *data, const unsigned int size, const char *name)
{
  rundel_check_t res;
  FILE *f=tmpfile();
  if(f==NULL)
    return RUNDEL_CHECK_NONE;
  fwrite(data, 1, size, f);
  fflush(f);
  res=rundel_check_content(f, size, name);
  fclose(f);
  return res;
}

/* Content checks. A fragmented file, not detected with the FAT, should be detected here */
static void test_content(void)
{
  unsigned char jpg[8*CLUSTER];
  unsigned char png[200];
  unsigned char mp4[4000];
  unsigned int i;
  run_t run;
  const rundel_entry_t *entry;
  test_name="content";
  /* JPEG: SOI, APP0, SOS, entropy-coded data, EOI */
  fill(jpg, sizeof(jpg), 3);
  for(i=0; i<sizeof(jpg)-1; i++)
    if(jpg[i]==0xff)
      jpg[i+1]=0;
  memcpy(jpg, "\xff\xd8\xff\xe0\x00\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0", 20);
  memcpy(jpg+20, "\xff\xda\x00\x08\x01\x01\0\0\x3f\0\x11", 11);
  memcpy(jpg+sizeof(jpg)-3, "\x11\xff\xd9", 3);
  CHECK(check_buffer(jpg, sizeof(jpg), "a.JPG")==RUNDEL_CHECK_STRUCTURE);
  CHECK(check_buffer(jpg, sizeof(jpg)-2, "a.jpg")==RUNDEL_CHECK_MISMATCH);
  CHECK(check_buffer(jpg+1, sizeof(jpg)-1, "a.jpg")==RUNDEL_CHECK_MISMATCH);
  /* PNG */
  memset(png, 0, sizeof(png));
  memcpy(png, "\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR", 16);
  memcpy(png+33, "\0\0\0\x10IDAT", 8);
  memcpy(png+33+28, "\0\0\0\0IEND", 8);
  CHECK(check_buffer(png, 33+28+12, "a.png")==RUNDEL_CHECK_STRUCTURE);
  CHECK(check_buffer(png, 33+28, "a.png")==RUNDEL_CHECK_MISMATCH);
  /* MP4 */
  memset(mp4, 0, sizeof(mp4));
  memcpy(mp4, "\0\0\0\x10" "ftypisom", 12);
  memcpy(mp4+16, "\0\0\x0b\xb8" "mdat", 8);
  memcpy(mp4+16+3000, "\0\0\0\x64" "moov", 8);
  CHECK(check_buffer(mp4, 3116, "a.mp4")==RUNDEL_CHECK_STRUCTURE);
  CHECK(check_buffer(mp4, 3100, "a.MOV")==RUNDEL_CHECK_MISMATCH);
  CHECK(check_buffer(mp4, 3016, "a.3gp")==RUNDEL_CHECK_MISMATCH);
  /* others */
  CHECK(check_buffer((const unsigned char *)"RIFF\x04\0\0\0AVI ", 12, "a.avi")==RUNDEL_CHECK_HEADER);
  CHECK(check_buffer((const unsigned char *)"RIFF\x24\0\0\0AVI ", 12, "a.avi")==RUNDEL_CHECK_MISMATCH);
  CHECK(check_buffer((const unsigned char *)"II*\0\x10\0\0\0CR", 10, "a.cr2")==RUNDEL_CHECK_HEADER);
  CHECK(check_buffer(jpg, 1000, "a.cr2")==RUNDEL_CHECK_MISMATCH);
  CHECK(check_buffer(jpg, 1000, "a.xyz")==RUNDEL_CHECK_NONE);
  CHECK(check_buffer(jpg, 1000, "noext")==RUNDEL_CHECK_NONE);
  image_new();
  put_contiguous(20, jpg, sizeof(jpg));
  add_raw(0, "GOOD    JPG", ATTR_ARCH, 20, sizeof(jpg), DATE_MID, 1);
  /* The third cluster is stored after a hole that is now free */
  {
    static const unsigned int frag[]= { 40, 41, 50, 51, 52, 53, 54, 55, 0 };
    put_data(frag, jpg, sizeof(jpg), 0);
    fill(cluster_ptr(42), 6*CLUSTER, 99);
    add_raw(0, "FRAG    JPG", ATTR_ARCH, 40, sizeof(jpg), DATE_MID, 1);
  }
  run_all(&run);
  entry=find_entry(&run, "/_OOD.JPG", 0);
  CHECK(entry->status==RUNDEL_ST_RECOVERED && entry->check==RUNDEL_CHECK_STRUCTURE);
  CHECK(strcmp(rundel_confidence(entry), "high")==0);
  CHECK(is_output(&run, entry, "recovered/_OOD.JPG", jpg, sizeof(jpg)));
  CHECK(rundel_count_unverified(run.ru)==0);
  entry=find_entry(&run, "/_RAG.JPG", 0);
  CHECK(entry->forecast==RUNDEL_ST_RECOVERED && entry->status==RUNDEL_ST_PARTIAL);
  CHECK((entry->warnings & RUNDEL_W_CONTENT_MISMATCH)!=0);
  run_end(&run);
}

/* Random corruption of the metadata: no crash, no loop, source unmodified and
 * no path outside of the session directory */
static void test_fuzz(void)
{
  unsigned int seed;
  test_name="fuzz";
  for(seed=1; seed<=60; seed++)
  {
    unsigned char noise[600];
    unsigned int i;
    run_t run;
    image_new();
    fill(data1, 6000, 1);
    make_dir(0, 10, "DIR1       ", 0);
    make_dir(10, 11, "DIR2       ", 0);
    make_dir(11, 12, "DELDIR     ", 1);
    for(i=0; i<20; i++)
    {
      char name[12];
      snprintf(name, sizeof(name), "F%02u     BIN", i);
      add_lfn_ascii(10+i%3, "a quite long filename.bin", name, i&1);
      put_contiguous(100+4*i, data1, 6000);
      add_raw(10+i%3, name, ATTR_ARCH, 100+4*i, 6000, DATE_MID, i&1);
    }
    fill(noise, sizeof(noise), seed);
    for(i=0; i+6<=sizeof(noise); i+=6)
    {
      /* root directory, the 3 subdirectories and the first sector of the FAT */
      const unsigned int pos=noise[i]|(noise[i+1]<<8);
      switch(noise[i+2]%5)
      {
	case 0:
	  image[ROOT_START*SECTOR + pos%256]=noise[i+3];
	  break;
	case 1:
	  image[SECTOR + pos%SECTOR]=noise[i+3];
	  if(noise[i+4]&1)
	    image[(1+FAT_LEN)*SECTOR + pos%SECTOR]=noise[i+3];
	  break;
	default:
	  cluster_ptr(10+noise[i+2]%5-2)[pos%CLUSTER]=noise[i+3];
	  break;
      }
    }
    run_all(&run);
    for(i=0; i<run.ru->entries_nbr; i++)
    {
      const rundel_entry_t *entry=run.ru->entries[i];
      CHECK(entry->output==NULL || (strstr(entry->output, "../")==NULL && session_exists(&run, entry->output)));
      CHECK(entry->is_dir || entry->status!=RUNDEL_ST_PENDING);
    }
    run_end(&run);
  }
}

int main(void)
{
  const char *tmp=getenv("TMPDIR");
  if(setlocale(LC_ALL, "C.UTF-8")==NULL)
    setlocale(LC_ALL, "");
  snprintf(work_dir, sizeof(work_dir), "%.200s/test_rundel.XXXXXX", (tmp==NULL || tmp[0]=='\0' ? "." : tmp));
  if(mkdtemp(work_dir)==NULL)
  {
    printf("FATAL: can't create %s: %s\n", work_dir, strerror(errno));
    return 1;
  }
  image=(unsigned char *)MALLOC(IMAGE_SIZE);
  test_root();
  test_nested();
  test_deleted_dirs();
  test_dir_identity();
  test_chain();
  test_reused();
  test_conflict();
  test_corrupted();
  test_names();
  test_fat_mismatch();
  test_read_errors();
  test_large_and_stop();
  test_selection();
  test_unsupported();
  test_destination();
  test_content();
  test_fuzz();
  free(image);
  remove_tree(work_dir);
  printf("%u checks, %u errors\n", nbr_checks, nbr_errors);
  return (nbr_errors==0 ? 0 : 1);
}
