/* cifs_upload — push a staged payload to a remote SMB/CIFS share. */
#include "cifs_bof.h"

void go(char *Buffer, int Length) {
  cifs_datap p;
  cifs_data_parse(&p, Buffer, Length);
  char *src = cifs_data_arg(&p);
  char *dest = cifs_data_arg(&p);
  int chunk_kb = cifs_data_int(&p);
  int delete_src = cifs_data_int(&p);
  int verify = cifs_data_int(&p);
  cifs_upload_cmd(src, dest, chunk_kb, delete_src, verify);
}
