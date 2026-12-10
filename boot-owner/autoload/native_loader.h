#ifndef A7R_PAYLOAD_NATIVE_LOADER_H
#define A7R_PAYLOAD_NATIVE_LOADER_H
#include "payload_loader.h"
#include "payload_manifest.h"
#include "verify_file_hash.h"
#include "../platform/platform.h"
struct pln_context {
 struct np_context *platform;
 const uint8_t *expected_installation;
 void *owner_context;
 int (*eligible)(void *,uint32_t *);
 int (*activation)(void *,uint32_t *,uint32_t *);
 struct a7r_payload_manifest manifest;
 uint32_t manifest_verified,manifest_absent,artifact_verified;
 struct vf_state verifier;
 struct vf_config config[VF_FILES];
 struct vf_identity manifest_identity,owner_identity;
 uint32_t verify_steps,verify_failed,close_uncertain;
 uint32_t platform_checks,platform_error,platform_close_uncertain;
 uint32_t resolve_owner_revoked;
};
struct pl_port pln_ports(struct pln_context *);
#endif
