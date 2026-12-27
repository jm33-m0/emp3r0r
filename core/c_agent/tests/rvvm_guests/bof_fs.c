/* Test BOF: filesystem, descriptor, seek/pread/pwrite, pipe, copy, and
 * file-backed mmap syscalls through the RVVM Linux gate. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

int go(char *args, int len) {
  (void)args;
  (void)len;

  char base[256], level[300], nested[300], file[300], file2[300], sym[300],
      hlink[300], copyf[300];
  if (snprintf(base, sizeof base, "/tmp/rv_bof_fs_%d", (int)getpid()) >=
          (int)sizeof base ||
      snprintf(level, sizeof level, "%s/a", base) >= (int)sizeof level ||
      snprintf(nested, sizeof nested, "%s/a/b", base) >= (int)sizeof nested ||
      snprintf(file, sizeof file, "%s/x", base) >= (int)sizeof file ||
      snprintf(file2, sizeof file2, "%s/y", base) >= (int)sizeof file2 ||
      snprintf(sym, sizeof sym, "%s/sym", base) >= (int)sizeof sym ||
      snprintf(hlink, sizeof hlink, "%s/hl", base) >= (int)sizeof hlink ||
      snprintf(copyf, sizeof copyf, "%s/cp", base) >= (int)sizeof copyf)
    return 1;

  /* mkdirat, one level at a time, exactly what fs_mkdir_p does. */
  if (mkdir(base, 0700) != 0)
    return 2;
  if (mkdir(level, 0700) != 0)
    return 3;
  if (mkdir(nested, 0700) != 0)
    return 4;

  /* chdir and getcwd must agree, and the original directory must be
   * restorable: the guest changes the agent's own working directory. */
  char saved[1024];
  if (getcwd(saved, sizeof saved) == NULL)
    return 5;
  if (chdir(nested) != 0)
    return 6;
  char now[1024];
  if (getcwd(now, sizeof now) == NULL)
    return 7;
  if (strcmp(now, nested) != 0)
    return 8;
  if (chdir(saved) != 0)
    return 9;

  /* Write, _llseek (SEEK_SET/CUR/END), pread64/pwrite64, ftruncate64, fsync. */
  int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0600);
  if (fd < 0)
    return 10;
  static const char payload[] = "0123456789abcdef";
  if (write(fd, payload, 16) != 16)
    return 11;
  if (lseek(fd, 0, SEEK_END) != 16)
    return 12;
  if (lseek(fd, 4, SEEK_SET) != 4)
    return 13;
  if (lseek(fd, 2, SEEK_CUR) != 6)
    return 14;
  char buf[32];
  if (read(fd, buf, 4) != 4 || memcmp(buf, "6789", 4) != 0)
    return 15;
  if (pwrite(fd, "WXYZ", 4, 2) != 4)
    return 16;
  if (pread(fd, buf, 8, 0) != 8 || memcmp(buf, "01WXYZ67", 8) != 0)
    return 17;
  if (ftruncate(fd, 10) != 0)
    return 18;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size != 10)
    return 19;
  if (fchmod(fd, 0640) != 0 || fsync(fd) != 0 || fdatasync(fd) != 0)
    return 20;

  /* statfs / fstatfs */
  struct statfs sfs;
  if (fstatfs(fd, &sfs) != 0 || sfs.f_bsize == 0)
    return 21;
  if (statfs(base, &sfs) != 0 || sfs.f_bsize == 0)
    return 22;

  /* dup and dup3 into a tracked guest descriptor slot */
  int dfd1 = dup(fd);
  if (dfd1 < 1024 || dfd1 == fd)
    return 23;
  int dfd2 = dup3(fd, fd + 20, O_CLOEXEC);
  if (dfd2 != fd + 20)
    return 24;
  if (pread(dfd2, buf, 4, 2) != 4 || memcmp(buf, "WXYZ", 4) != 0)
    return 25;
  close(dfd2);
  close(dfd1);

  /* File-backed mmap (MAP_PRIVATE and MAP_SHARED) + msync + munmap. */
  if (ftruncate(fd, 4096) != 0)
    return 26;
  char *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  if (mp == MAP_FAILED)
    return 27;
  if (memcmp(mp, "01WXYZ67", 8) != 0)
    return 28;
  mp[0] = 'Q'; /* private COW must not hit the file */
  if (munmap(mp, 4096) != 0)
    return 29;
  if (pread(fd, buf, 1, 0) != 1 || buf[0] != '0')
    return 30;

  char *ms = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (ms == MAP_FAILED)
    return 31;
  ms[0] = 'M';
  if (msync(ms, 4096, MS_SYNC) != 0)
    return 32;
  if (munmap(ms, 4096) != 0)
    return 33;
  if (pread(fd, buf, 1, 0) != 1 || buf[0] != 'M')
    return 34;

  /* sendfile into a second file. */
  int cfd = open(copyf, O_CREAT | O_RDWR | O_TRUNC, 0600);
  if (cfd < 0)
    return 35;
  off_t soff = 0;
  if (sendfile(cfd, fd, &soff, 8) != 8 || soff != 8)
    return 36;
  if (pread(cfd, buf, 8, 0) != 8 || memcmp(buf, "M1WXYZ67", 8) != 0)
    return 37;
  close(cfd);
  close(fd);

  /* stdio fseek/ftell exercise _llseek through musl. */
  FILE *fp = fopen(file, "rb");
  if (fp == NULL)
    return 38;
  if (fseek(fp, 123, SEEK_SET) != 0 || ftell(fp) != 123) {
    fclose(fp);
    return 39;
  }
  fclose(fp);

  /* rename, access, symlink/readlink, hard link, utimensat, umask. */
  if (rename(file, file2) != 0)
    return 40;
  if (access(file2, R_OK | W_OK) != 0)
    return 41;
  if (symlink(file2, sym) != 0)
    return 42;
  ssize_t rlen = readlink(sym, buf, sizeof buf - 1);
  if (rlen <= 0)
    return 43;
  buf[rlen] = '\0';
  if (strcmp(buf, file2) != 0)
    return 44;
  if (link(file2, hlink) != 0)
    return 45;

  struct timespec ts[2] = {{1700000000, 0}, {1700000000, 0}};
  if (utimensat(AT_FDCWD, file2, ts, 0) != 0)
    return 46;
  if (stat(file2, &st) != 0 || st.st_mtime != 1700000000)
    return 47;

  mode_t old_um = umask(0077);
  if (umask(old_um) != 0077)
    return 48;

  /* pipe2 */
  int pfd[2] = {-1, -1};
  if (pipe2(pfd, O_CLOEXEC) != 0)
    return 49;
  if (write(pfd[1], "pipe", 4) != 4 || read(pfd[0], buf, 4) != 4 ||
      memcmp(buf, "pipe", 4) != 0)
    return 50;
  close(pfd[0]);
  close(pfd[1]);

  /* Cleanup */
  if (unlink(copyf) != 0 || unlink(hlink) != 0 || unlink(sym) != 0 ||
      unlink(file2) != 0)
    return 51;
  if (rmdir(nested) != 0 || rmdir(level) != 0 || rmdir(base) != 0)
    return 52;
  return 0;
}
