/* cifs_rm — remove a file or empty directory from a remote SMB/CIFS share. */
#include "cifs_bof.h"

void go(char *Buffer, int Length) {
  cifs_datap p;
  cifs_data_parse(&p, Buffer, Length);
  char *dest = cifs_data_arg(&p);
  int rmdir = cifs_data_int(&p);
  cifs_delete_cmd(dest, rmdir);
}
