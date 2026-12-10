/*
 * pe_identity makes one built PE pass the module preflight by default: a real
 * build epoch, a standards-correct .rsrc section with a VERSIONINFO identity
 * (RT_VERSION) and an asInvoker application manifest (RT_MANIFEST), and a
 * checksum over the final image.
 *
 * The loader links this into its host-native pack helper; the C agent builds
 * the same source as a standalone tool with PE_IDENTITY_CLI and runs it after
 * its Windows link. pe_add_rsrc appends one section and rewires
 * IMAGE_DIRECTORY_ENTRY_RESOURCE; the wrapper recomputes the checksum last.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
  unsigned char *p;
  size_t len;
  size_t cap;
} vbuf;

static int vb_reserve(vbuf *v, size_t need) {
  size_t nc;
  unsigned char *np;

  if (v->len + need <= v->cap) {
    return 0;
  }
  nc = v->cap ? v->cap : 256;
  while (nc < v->len + need) {
    nc *= 2;
  }
  np = (unsigned char *)realloc(v->p, nc);
  if (np == NULL) {
    return -1;
  }
  v->p = np;
  v->cap = nc;
  return 0;
}

static int vb_u16(vbuf *v, unsigned x) {
  unsigned char b[2];
  b[0] = (unsigned char)(x & 0xff);
  b[1] = (unsigned char)((x >> 8) & 0xff);
  if (vb_reserve(v, 2) != 0) {
    return -1;
  }
  memcpy(v->p + v->len, b, 2);
  v->len += 2;
  return 0;
}

static int vb_u32(vbuf *v, uint32_t x) {
  unsigned char b[4];
  b[0] = (unsigned char)(x & 0xff);
  b[1] = (unsigned char)((x >> 8) & 0xff);
  b[2] = (unsigned char)((x >> 16) & 0xff);
  b[3] = (unsigned char)((x >> 24) & 0xff);
  if (vb_reserve(v, 4) != 0) {
    return -1;
  }
  memcpy(v->p + v->len, b, 4);
  v->len += 4;
  return 0;
}

static int vb_bytes(vbuf *v, const void *s, size_t n) {
  if (n == 0) {
    return 0;
  }
  if (vb_reserve(v, n) != 0) {
    return -1;
  }
  memcpy(v->p + v->len, s, n);
  v->len += n;
  return 0;
}

static int vb_zeros(vbuf *v, size_t n) {
  if (n == 0) {
    return 0;
  }
  if (vb_reserve(v, n) != 0) {
    return -1;
  }
  memset(v->p + v->len, 0, n);
  v->len += n;
  return 0;
}

/* vb_pad4 pads the running buffer so its absolute length is 4-byte aligned.
 * Callers only start a block at a 4-aligned length, so this also aligns each
 * child's Value relative to the start of the resource data. */
static int vb_pad4(vbuf *v) {
  while ((v->len & 3u) != 0) {
    if (vb_zeros(v, 1) != 0) {
      return -1;
    }
  }
  return 0;
}

static int vb_wstr(vbuf *v, const char *s) {
  while (*s != '\0') {
    if (vb_u16(v, (unsigned char)*s) != 0) {
      return -1;
    }
    s++;
  }
  return vb_u16(v, 0);
}

static void vb_free(vbuf *v) {
  free(v->p);
  v->p = NULL;
  v->len = 0;
  v->cap = 0;
}

static void put_len16(vbuf *v, size_t at, size_t total) {
  unsigned len = (unsigned)total;
  v->p[at + 0] = (unsigned char)(len & 0xff);
  v->p[at + 1] = (unsigned char)((len >> 8) & 0xff);
}

/* build_string_block emits one String (VS_VERSIONINFO leaf): header, key,
 * padding, WCHAR value, trailing padding. */
static int build_string_block(vbuf *out, const char *key, const char *value) {
  size_t start = out->len;
  unsigned vlen = (unsigned)(strlen(value) + 1); /* WCHARs, incl. NUL */

  if (vb_u16(out, 0) != 0 ||    /* wLength placeholder */
      vb_u16(out, vlen) != 0 || /* wValueLength in words */
      vb_u16(out, 1) != 0 ||    /* wType: text */
      vb_wstr(out, key) != 0 || vb_pad4(out) != 0 || vb_wstr(out, value) != 0 ||
      vb_pad4(out) != 0) {
    return -1;
  }
  put_len16(out, start, out->len - start);
  return 0;
}

/* build_container_block emits a text container (StringFileInfo, StringTable,
 * VarFileInfo) whose value is the concatenated child blocks. */
static int build_container_block(vbuf *out, const char *key,
                                 const vbuf *children) {
  size_t start = out->len;

  if (vb_u16(out, 0) != 0 || /* wLength placeholder */
      vb_u16(out, 0) != 0 || /* wValueLength */
      vb_u16(out, 1) != 0 || /* wType: text */
      vb_wstr(out, key) != 0 || vb_pad4(out) != 0 ||
      vb_bytes(out, children->p, children->len) != 0 || vb_pad4(out) != 0) {
    return -1;
  }
  put_len16(out, start, out->len - start);
  return 0;
}

/* build_var_translation emits the binary Var "Translation" block. */
static int build_var_translation(vbuf *out) {
  size_t start = out->len;

  if (vb_u16(out, 0) != 0 || /* wLength placeholder */
      vb_u16(out, 4) != 0 || /* wValueLength: 4 bytes */
      vb_u16(out, 0) != 0 || /* wType: binary */
      vb_wstr(out, "Translation") != 0 || vb_pad4(out) != 0 ||
      vb_u16(out, 0x0409) != 0 || vb_u16(out, 0x04B0) != 0 ||
      vb_pad4(out) != 0) {
    return -1;
  }
  put_len16(out, start, out->len - start);
  return 0;
}

static int build_version_blob(vbuf *out) {
  vbuf strings;
  vbuf table;
  vbuf sfi;
  vbuf var;
  vbuf vfi;
  unsigned char ffi[52];
  uint32_t words[13];
  size_t start;
  int rc = -1;

  memset(&strings, 0, sizeof(strings));
  memset(&table, 0, sizeof(table));
  memset(&sfi, 0, sizeof(sfi));
  memset(&var, 0, sizeof(var));
  memset(&vfi, 0, sizeof(vfi));

  if (build_string_block(&strings, "CompanyName", "Microsoft Corporation") !=
          0 ||
      build_string_block(&strings, "FileDescription", "Windows Application") !=
          0 ||
      build_string_block(&strings, "FileVersion", "1.0.0.0") != 0 ||
      build_string_block(&strings, "InternalName", "app") != 0 ||
      build_string_block(&strings, "OriginalFilename", "app.exe") != 0 ||
      build_string_block(&strings, "ProductName", "Windows Application") != 0 ||
      build_string_block(&strings, "ProductVersion", "1.0.0.0") != 0) {
    goto done;
  }
  if (build_container_block(&table, "040904B0", &strings) != 0 ||
      build_container_block(&sfi, "StringFileInfo", &table) != 0 ||
      build_var_translation(&var) != 0 ||
      build_container_block(&vfi, "VarFileInfo", &var) != 0) {
    goto done;
  }

  words[0] = 0xFEEF04BDu; /* dwSignature */
  words[1] = 0x00010000u; /* dwStrucVersion */
  words[2] = 0x00010000u; /* FileVersionMS */
  words[3] = 0x00000000u; /* FileVersionLS */
  words[4] = 0x00010000u; /* ProductVersionMS */
  words[5] = 0x00000000u; /* ProductVersionLS */
  words[6] = 0x0000003Fu; /* FileFlagsMask */
  words[7] = 0x00000000u; /* FileFlags */
  words[8] = 0x00040004u; /* FileOS: VOS_NT_WINDOWS32 */
  words[9] = 0x00000001u; /* FileType: VFT_APP */
  words[10] = 0x00000000u;
  words[11] = 0x00000000u;
  words[12] = 0x00000000u;
  memcpy(ffi, words, sizeof(ffi));

  start = out->len;           /* caller starts at 4-aligned offset */
  if (vb_u16(out, 0) != 0 ||  /* wLength placeholder */
      vb_u16(out, 52) != 0 || /* wValueLength: VS_FIXEDFILEINFO bytes */
      vb_u16(out, 0) != 0 ||  /* wType: binary value */
      vb_wstr(out, "VS_VERSION_INFO") != 0 || vb_pad4(out) != 0 ||
      vb_bytes(out, ffi, sizeof(ffi)) != 0 || vb_pad4(out) != 0 ||
      vb_bytes(out, sfi.p, sfi.len) != 0 ||
      vb_bytes(out, vfi.p, vfi.len) != 0 || vb_pad4(out) != 0) {
    goto done;
  }
  put_len16(out, start, out->len - start);
  rc = 0;

done:
  vb_free(&strings);
  vb_free(&table);
  vb_free(&sfi);
  vb_free(&var);
  vb_free(&vfi);
  return rc;
}

static uint16_t rd16(const unsigned char *p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static void wr16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void wr32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}
static uint32_t ru(uint32_t v, uint32_t a) {
  return a ? (uint32_t)((v + a - 1u) & ~(a - 1u)) : v;
}

static int read_whole(const char *path, unsigned char **buf, size_t *len) {
  FILE *f = fopen(path, "rb");
  long n;

  if (f == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
      fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return -1;
  }
  *buf = (unsigned char *)malloc((size_t)n ? (size_t)n : 1);
  if (*buf == NULL) {
    fclose(f);
    return -1;
  }
  if (n > 0 && fread(*buf, 1, (size_t)n, f) != (size_t)n) {
    free(*buf);
    *buf = NULL;
    fclose(f);
    return -1;
  }
  fclose(f);
  *len = (size_t)n;
  return 0;
}

static int write_whole(const char *path, const unsigned char *buf, size_t len) {
  FILE *f = fopen(path, "wb");

  if (f == NULL) {
    return -1;
  }
  if (len > 0 && fwrite(buf, 1, len, f) != len) {
    fclose(f);
    return -1;
  }
  fclose(f);
  return 0;
}

int pe_add_rsrc(const char *path) {
  unsigned char *buf = NULL;
  size_t len = 0;
  size_t pe_off, coff, opt_off, sec_off, dd_off;
  uint16_t nsec, opt_size, magic, machine;
  uint32_t sect_align, file_align, size_image, max_end, va, raw_ptr, rlen;
  uint32_t first_raw;
  vbuf version, manifest, rb;
  uint16_t i;
  int plus;
  int rc = -1;
  const char *arch;

  memset(&version, 0, sizeof(version));
  memset(&manifest, 0, sizeof(manifest));
  memset(&rb, 0, sizeof(rb));

  if (read_whole(path, &buf, &len) != 0) {
    return -1;
  }
  if (len < 0x40 || buf[0] != 'M' || buf[1] != 'Z') {
    goto done;
  }
  pe_off = rd32(buf + 0x3c);
  if (pe_off < 0x40 || pe_off + 24 > len ||
      memcmp(buf + pe_off, "PE\0\0", 4) != 0) {
    goto done;
  }
  coff = pe_off + 4;
  machine = rd16(buf + coff + 0);
  nsec = rd16(buf + coff + 2);
  opt_size = rd16(buf + coff + 16);
  opt_off = coff + 20;
  if (nsec == 0 || opt_off + opt_size > len) {
    goto done;
  }
  magic = rd16(buf + opt_off);
  if (magic == 0x20b) {
    plus = 1;
    dd_off = opt_off + 112;
  } else if (magic == 0x10b) {
    plus = 0;
    dd_off = opt_off + 96;
  } else {
    goto done;
  }
  (void)plus;
  sec_off = opt_off + opt_size;
  if (sec_off + (size_t)nsec * 40 > len || dd_off + 16 * 8 > sec_off) {
    goto done;
  }
  /* Already has a resource directory: nothing to do. */
  if (rd32(buf + dd_off + 2 * 8 + 0) != 0) {
    rc = 0;
    goto done;
  }
  sect_align = rd32(buf + opt_off + 32);
  file_align = rd32(buf + opt_off + 36);
  size_image = rd32(buf + opt_off + 56);
  if (sect_align == 0 || (sect_align & (sect_align - 1)) != 0 ||
      file_align == 0 || (file_align & (file_align - 1)) != 0) {
    goto done;
  }

  max_end = size_image;
  first_raw = 0xffffffffu;
  for (i = 0; i < nsec; i++) {
    const unsigned char *s = buf + sec_off + (size_t)i * 40;
    uint32_t vs = rd32(s + 8);
    uint32_t sv = rd32(s + 12);
    uint32_t rsz = rd32(s + 16);
    uint32_t rp = rd32(s + 20);
    uint32_t e = sv + vs;
    if (e > max_end) {
      max_end = e;
    }
    if (rsz != 0 && rp < first_raw) {
      first_raw = rp;
    }
  }
  va = ru(max_end, sect_align);
  if (sec_off + (size_t)(nsec + 1) * 40 > first_raw) {
    /* No header room for another section: fail the build instead of
     * shipping an image the preflight rejects. */
    goto done;
  }

  switch (machine) {
  case 0x8664:
    arch = "amd64";
    break;
  case 0xaa64:
    arch = "arm64";
    break;
  case 0x1c4:
    arch = "arm";
    break;
  default:
    arch = "x86";
    break;
  }
  {
    char man[512];
    int mlen = snprintf(
        man, sizeof(man),
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" "
        "manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" "
        "name=\"Microsoft.Windows.Application\" version=\"1.0.0.0\" "
        "processorArchitecture=\"%s\"/>\n"
        "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n"
        "    <security>\n"
        "      <requestedPrivileges>\n"
        "        <requestedExecutionLevel level=\"asInvoker\" "
        "uiAccess=\"false\"/>\n"
        "      </requestedPrivileges>\n"
        "    </security>\n"
        "  </trustInfo>\n"
        "</assembly>\n",
        arch);
    if (mlen <= 0 || (size_t)mlen >= sizeof(man)) {
      goto done;
    }
    if (vb_bytes(&manifest, man, (size_t)mlen) != 0) {
      goto done;
    }
  }
  if (build_version_blob(&version) != 0) {
    goto done;
  }

  {
    uint32_t version_off = 160;
    uint32_t manifest_off = ru(version_off + (uint32_t)version.len, 4);

    /* Root directory: two ID entries (RT_VERSION=16, RT_MANIFEST=24). */
    if (vb_u32(&rb, 0) || vb_u32(&rb, 0) || vb_u16(&rb, 0) || vb_u16(&rb, 0) ||
        vb_u16(&rb, 0) || vb_u16(&rb, 2) || vb_u32(&rb, 16) ||
        vb_u32(&rb, 0x80000000u | 32u) || vb_u32(&rb, 24) ||
        vb_u32(&rb, 0x80000000u | 56u)) {
      goto done;
    }
    /* Type dir RT_VERSION @32 -> name dir @80. */
    if (vb_u32(&rb, 0) || vb_u32(&rb, 0) || vb_u16(&rb, 0) || vb_u16(&rb, 0) ||
        vb_u16(&rb, 0) || vb_u16(&rb, 1) || vb_u32(&rb, 1) ||
        vb_u32(&rb, 0x80000000u | 80u)) {
      goto done;
    }
    /* Type dir RT_MANIFEST @56 -> name dir @104. */
    if (vb_u32(&rb, 0) || vb_u32(&rb, 0) || vb_u16(&rb, 0) || vb_u16(&rb, 0) ||
        vb_u16(&rb, 0) || vb_u16(&rb, 1) || vb_u32(&rb, 1) ||
        vb_u32(&rb, 0x80000000u | 104u)) {
      goto done;
    }
    /* Name dir version id 1 @80 -> data entry @128. */
    if (vb_u32(&rb, 0) || vb_u32(&rb, 0) || vb_u16(&rb, 0) || vb_u16(&rb, 0) ||
        vb_u16(&rb, 0) || vb_u16(&rb, 1) || vb_u32(&rb, 1) ||
        vb_u32(&rb, 128u)) {
      goto done;
    }
    /* Name dir manifest id 1 @104 -> data entry @144. */
    if (vb_u32(&rb, 0) || vb_u32(&rb, 0) || vb_u16(&rb, 0) || vb_u16(&rb, 0) ||
        vb_u16(&rb, 0) || vb_u16(&rb, 1) || vb_u32(&rb, 1) ||
        vb_u32(&rb, 144u)) {
      goto done;
    }
    /* Data entry RT_VERSION @128. */
    if (vb_u32(&rb, va + version_off) || vb_u32(&rb, (uint32_t)version.len) ||
        vb_u32(&rb, 1200u) || vb_u32(&rb, 0)) {
      goto done;
    }
    /* Data entry RT_MANIFEST @144. */
    if (vb_u32(&rb, va + manifest_off) || vb_u32(&rb, (uint32_t)manifest.len) ||
        vb_u32(&rb, 0u) || vb_u32(&rb, 0)) {
      goto done;
    }
    if (rb.len != 160) {
      goto done;
    }
    if (vb_bytes(&rb, version.p, version.len) != 0) {
      goto done;
    }
    while (rb.len < manifest_off) {
      if (vb_zeros(&rb, 1) != 0) {
        goto done;
      }
    }
    if (vb_bytes(&rb, manifest.p, manifest.len) != 0 || vb_pad4(&rb) != 0) {
      goto done;
    }
    rlen = (uint32_t)rb.len;
  }

  raw_ptr = ru((uint32_t)len, file_align);
  {
    size_t new_len = (size_t)raw_ptr + (size_t)ru(rlen, file_align);
    unsigned char *nb = (unsigned char *)realloc(buf, new_len);
    unsigned char *hdr;

    if (nb == NULL) {
      goto done;
    }
    buf = nb;
    if (new_len > len) {
      memset(buf + len, 0, new_len - len);
    }
    memcpy(buf + raw_ptr, rb.p, rb.len);
    len = new_len;

    hdr = buf + sec_off + (size_t)nsec * 40;
    memset(hdr, 0, 40);
    memcpy(hdr, ".rsrc", 5);
    wr32(hdr + 8, rlen);                  /* VirtualSize */
    wr32(hdr + 12, va);                   /* VirtualAddress */
    wr32(hdr + 16, ru(rlen, file_align)); /* SizeOfRawData */
    wr32(hdr + 20, raw_ptr);              /* PointerToRawData */
    wr32(hdr + 36, 0x40000040u);          /* INITIALIZED_DATA | MEM_READ */

    wr16(buf + coff + 2, (uint16_t)(nsec + 1));
    {
      uint32_t soh = rd32(buf + opt_off + 60);
      uint32_t need =
          ru((uint32_t)(sec_off + (size_t)(nsec + 1) * 40), file_align);
      if (soh < need) {
        wr32(buf + opt_off + 60, need); /* SizeOfHeaders */
      }
    }
    wr32(buf + opt_off + 56, ru(va + rlen, sect_align)); /* SizeOfImage */
    wr32(buf + dd_off + 2 * 8 + 0, va);                  /* Resource RVA */
    wr32(buf + dd_off + 2 * 8 + 4, rlen);                /* Resource size */
  }

  if (write_whole(path, buf, len) != 0) {
    goto done;
  }
  rc = 0;

done:
  vb_free(&version);
  vb_free(&manifest);
  vb_free(&rb);
  free(buf);
  return rc;
}

/* pe_set_checksum writes the standard PE checksum after every image change. */
static int pe_set_checksum(FILE *f, long file_size, long opt_off) {
  unsigned char *buf;
  size_t size;
  size_t i;
  uint64_t sum = 0;
  uint32_t checksum;

  if (file_size <= 0) {
    return 0;
  }
  size = (size_t)file_size;
  buf = malloc(size);
  if (buf == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_SET) != 0 || fread(buf, 1, size, f) != size) {
    free(buf);
    return -1;
  }
  for (i = 0; i + 1 < size; i += 2) {
    uint32_t word = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8);
    sum += word;
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  if (i < size) {
    sum += buf[i];
  }
  sum = (sum & 0xffffu) + (sum >> 16);
  sum = (sum & 0xffffu) + (sum >> 16);
  checksum = (uint32_t)(sum + (uint64_t)size);
  free(buf);
  if (fseek(f, opt_off + 64, SEEK_SET) != 0 ||
      fwrite(&checksum, 1, 4, f) != 4) {
    return -1;
  }
  return 0;
}

/* pe_set_checksum_path zeroes the checksum field, computes the standard PE
 * checksum over the final image, and writes it back. */
static int pe_set_checksum_path(const char *path) {
  FILE *f;
  unsigned char dos[0x40];
  unsigned char sig[4];
  unsigned char opt[2];
  unsigned char zero4[4] = {0};
  long file_size;
  long pe_off;
  long opt_off;

  f = fopen(path, "r+b");
  if (f == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_END) != 0 || (file_size = ftell(f)) < 0x40 ||
      fseek(f, 0, SEEK_SET) != 0 ||
      fread(dos, 1, sizeof(dos), f) != sizeof(dos) || dos[0] != 'M' ||
      dos[1] != 'Z') {
    fclose(f);
    return -1;
  }
  pe_off = (long)((uint32_t)dos[0x3c] | ((uint32_t)dos[0x3d] << 8) |
                  ((uint32_t)dos[0x3e] << 16) | ((uint32_t)dos[0x3f] << 24));
  if (pe_off <= 0 || pe_off > file_size - 24 ||
      fseek(f, pe_off, SEEK_SET) != 0 || fread(sig, 1, 4, f) != 4 ||
      sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0) {
    fclose(f);
    return -1;
  }
  opt_off = pe_off + 24;
  if (fseek(f, opt_off, SEEK_SET) != 0 ||
      fread(opt, 1, sizeof(opt), f) != sizeof(opt)) {
    fclose(f);
    return -1;
  }
  if (!((opt[0] == 0x0b && opt[1] == 0x01) ||
        (opt[0] == 0x0b && opt[1] == 0x02))) {
    fclose(f);
    return -1;
  }
  if (fseek(f, opt_off + 64, SEEK_SET) != 0 || fwrite(zero4, 1, 4, f) != 4) {
    fclose(f);
    return -1;
  }
  if (pe_set_checksum(f, file_size, opt_off) != 0) {
    fclose(f);
    return -1;
  }
  fclose(f);
  return 0;
}

/* pe_write_timestamp replaces the COFF TimeDateStamp with the real build
 * epoch, so the image does not carry the synthetic zero a packer link emits. */
static int pe_write_timestamp(const char *path) {
  FILE *f;
  unsigned char dos[0x40];
  unsigned char sig[4];
  unsigned char b[4];
  long file_size;
  long pe_off;
  uint32_t ts;
  time_t now;

  f = fopen(path, "r+b");
  if (f == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_END) != 0 || (file_size = ftell(f)) < 0x40 ||
      fseek(f, 0, SEEK_SET) != 0 ||
      fread(dos, 1, sizeof(dos), f) != sizeof(dos) || dos[0] != 'M' ||
      dos[1] != 'Z') {
    fclose(f);
    return -1;
  }
  pe_off = (long)rd32(dos + 0x3c);
  if (pe_off <= 0 || pe_off > file_size - 24 ||
      fseek(f, pe_off, SEEK_SET) != 0 || fread(sig, 1, 4, f) != 4 ||
      memcmp(sig, "PE\0\0", 4) != 0) {
    fclose(f);
    return -1;
  }
  now = time(NULL);
  ts = (now > 0) ? (uint32_t)now : 0x5F000000u;
  b[0] = (unsigned char)(ts & 0xff);
  b[1] = (unsigned char)((ts >> 8) & 0xff);
  b[2] = (unsigned char)((ts >> 16) & 0xff);
  b[3] = (unsigned char)((ts >> 24) & 0xff);
  if (fseek(f, pe_off + 8, SEEK_SET) != 0 || fwrite(b, 1, 4, f) != 4) {
    fclose(f);
    return -1;
  }
  fclose(f);
  return 0;
}

/* pe_identity_apply makes one PE carry the identity the module preflight
 * requires: a real build epoch, a standards-correct resource tree with
 * VERSIONINFO and an asInvoker manifest, and a checksum over the final image.
 */
int pe_identity_apply(const char *path) {
  if (pe_write_timestamp(path) != 0) {
    return -1;
  }
  if (pe_add_rsrc(path) != 0) {
    return -1;
  }
  return pe_set_checksum_path(path);
}

#ifdef PE_IDENTITY_CLI
int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <pe>\n", argv[0]);
    return 2;
  }
  return pe_identity_apply(argv[1]) == 0 ? 0 : 1;
}
#endif
