#ifndef PE_IDENTITY_H
#define PE_IDENTITY_H

#ifdef __cplusplus
extern "C" {
#endif

/* pe_identity_apply gives one PE a real build epoch, a VERSIONINFO and
 * asInvoker manifest resource tree, and a checksum over the final image. */
int pe_identity_apply(const char *path);

#ifdef __cplusplus
}
#endif

#endif
