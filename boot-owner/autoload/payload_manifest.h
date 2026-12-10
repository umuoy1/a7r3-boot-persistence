#ifndef A7R_PAYLOAD_MANIFEST_H
#define A7R_PAYLOAD_MANIFEST_H
#include <stdint.h>
#define A7R_PAYLOAD_MANIFEST_MAGIC "A7PBM001"
#define A7R_PAYLOAD_MANIFEST_BUILD 0x3120c001u
/* External root-owned, read-only 128-byte payload manifest generated AFTER
 * liba7r_boot_owner.so and liba7r_payload.so are built. Breaks the SHA-256
 * circular dependency between the persistent base owner and custom payloads. */
struct a7r_payload_manifest {
 char magic[8];
 uint32_t abi,bytes,build,entry_api,payload_bytes,entry_offset;
 uint8_t payload_sha256[32],entry_anchor[16],owner_sha256[32],installation[16];
};
_Static_assert(sizeof(struct a7r_payload_manifest)==128,"payload manifest ABI");
int pbm_validate(const struct a7r_payload_manifest *);
#endif
