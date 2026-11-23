#ifndef PANTO_H
#define PANTO_H

#include <stdint.h>
#include "panto_version.h"

#ifdef __cplusplus
extern "C" {
#endif

const char *panto_version(void);
void panto_version_numbers(uint32_t *major, uint32_t *minor, uint32_t *patch);

#ifdef __cplusplus
}
#endif

#endif /* PANTO_H */
