# Recursive Undelete

TestDisk's *Undelete* recovers the files you select, one directory at a time.
*Recursive Undelete* lists the whole filesystem, including the deleted directories,
copies every deleted file that can be recovered to another disk and writes a report.

## Before you start

1. **Stop using the card.** Every new file may overwrite the deleted ones.
2. **Work with an image**, not with the card, and keep the card untouched:

   ```bash
   sudo dd if=/dev/sdX of=card.dd bs=1M conv=noerror,sync status=progress
   ```

   Check twice which device is the card (`lsblk`). For a damaged card, use `ddrescue`.
3. Choose a destination on **another disk**, with enough free space.

## Build and install

Debian/Ubuntu:

```bash
sudo apt install build-essential autoconf automake pkg-config libncurses-dev
```

```bash
./autogen.sh && ./configure && make
```

```bash
make check
```

`src/testdisk` can be used without being installed. `sudo make install` installs it.
Optional libraries are listed in [INSTALL](INSTALL).

## Usage

### Menus

```bash
testdisk /readonly card.dd
```

Choose the partition table type, `Advanced`, the FAT16 partition, then `Recursive Undelete`.
This entry is only displayed for FAT16. Once the filesystem has been listed:

- `Recover` asks for a destination and recovers the selected files. Press Enter to stop:
  the files already recovered are kept.
- `Extensions` restricts the selection, i.e. `jpg,mp4`. Empty selects all the files.
- `Preview` lists the files: path, size, date, forecast and warnings.

### Command line

```bash
testdisk /readonly /cmd card.dd advanced,recursiveundelete,dest=/mnt/recovery
```

If the image has no partition table, use `partition_none,advanced,...`.
If there are several partitions, put the partition number before the command: `advanced,2,recursiveundelete,...`.

Parameters, separated by commas:

| Parameter | |
|---|---|
| `preview` | only write the report |
| `ext=jpg+png` | only these extensions |
| `unverifieddest` | go on if TestDisk can't check that the destination isn't on the source |
| `dest=directory` | existing directory, must be the last parameter |

Exit status: 0 complete, 1 failed or interrupted, 2 parameter or destination refused.
0 doesn't mean that all the files have been recovered, read the report.

## Result

Each run creates a new directory:

```
recoverfs_YYYYmmdd_HHMMSS/
  recovered/    no problem detected
  partial/      data is missing or doubtful
  report.txt
  report.json
```

The original directories, dates and read-only attribute are preserved, all the attributes
are in the report. Nothing is ever overwritten: if two files have the same name, the second
one is named `NAME_dup1.EXT`.

| Status | |
|---|---|
| `recovered` | complete, no problem detected |
| `partial` | saved, but incomplete, conflicting with another file, or content is not valid |
| `failed` | could have been recovered, but reading or writing has failed |
| `unrecoverable` | data is lost, nothing is saved |
| `duplicate` | another entry for the same file (i.e. renamed before being deleted) |
| `not_processed` | not selected, or recovery has been interrupted |

A preview uses `recoverable` and `partially_recoverable` instead, as nothing is recovered.

| Confidence | |
|---|---|
| `high` | the structure of the content is valid from start to end (JPEG, PNG, MP4/MOV/3GP), the FAT chain was still available, or the file is empty |
| `medium` | nothing wrong has been found, but the content **isn't verified** |
| `low` | partial |

## Limitations

- **Only FAT16.** FAT12, FAT32, exFAT and NTFS are refused. SD cards bigger than 2 GB
  usually use FAT32 or exFAT: use *Undelete* or PhotoRec.
- **When a file is deleted, FAT loses the list of its clusters**, only the first one is known.
  The file is assumed to be contiguous. If it was fragmented, it may be damaged. If some of its
  clusters are used by existing files, it's never reported as recovered.
- **A file reported as `recovered` with a `medium` confidence may be wrong.** If it has been
  overwritten by another file that has been deleted too, FAT keeps no trace of it. The report
  counts these files as "not verified". Open them before relying on them.
- Even a `high` confidence doesn't prove that each pixel is right, only that the structure is valid.
- The first character of a deleted short filename is lost and replaced by `_`. Long filenames
  are complete.
- Files whose directory entry has been overwritten can't be found. PhotoRec may recover them.
- A formatted card has no directory entries left: use PhotoRec.

## Safety

- The source is read using its own read-only file descriptor, nothing in this function writes to it.
  Without `/readonly`, TestDisk also opens the source in read-write mode for its
  other functions, but it writes only if you confirm it. Use `/readonly` to rule it out.
- A destination stored on the source is refused. This check is complete under Linux; on the other
  systems TestDisk may be unable to answer: it asks for a confirmation, or requires `unverifieddest`.
- A file is written under a temporary name and renamed once complete.

## Tests

`make check` runs `src/test_rundel`. It builds synthetic FAT16 images (no real media), recovers
them, compares each file with the original content and checks that the image hasn't been modified.

The code: `src/rundel.c` (listing and recovery), `src/rundel_chk.c` (content),
`src/rundel_dst.c` (destination), `src/rundel_report.c` (reports), `src/rundeln.c` (interface).
