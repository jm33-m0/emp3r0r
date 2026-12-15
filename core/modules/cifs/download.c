/* cifs_download — pull a file from a remote SMB/CIFS share to this agent. */
#include "cifs_bof.h"

void go(char *Buffer, int Length) {
  cifs_datap p;
  cifs_data_parse(&p, Buffer, Length);
  char *src = cifs_data_arg(&p);
  char *dest = cifs_data_arg(&p);
  int chunk_kb = cifs_data_int(&p);
  int verify = cifs_data_int(&p);
  cifs_download_cmd(src, dest, chunk_kb, verify);
}
