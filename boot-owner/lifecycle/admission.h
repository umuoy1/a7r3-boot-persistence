#ifndef A7R_ADMISSION_H
#define A7R_ADMISSION_H
#include <stdint.h>
#define ADM_CLOSED 1u
struct adm_gate {uint32_t word,fatal,reason,revokes,commits,rejected;};
void adm_init(struct adm_gate*);
int adm_revoke(struct adm_gate*,uint32_t reason);
uint32_t adm_word(const struct adm_gate*);
int adm_open(struct adm_gate*,uint32_t exact_closed_word);
#endif
