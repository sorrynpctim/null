#ifndef NULL_SELFTEST_H
#define NULL_SELFTEST_H
#include "null_core.h"
/* Returns NULL on pass or the failed check's name. Test data only. */
const char* null_selftest(const NullCrypto* crypto, void (*progress)(const char*));
#endif
