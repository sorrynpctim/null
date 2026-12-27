#ifndef NULL_BEARSSL_H
#define NULL_BEARSSL_H
/* BearSSL 0.6 uses both #ifdef and #if for its optional documentation macro.
 * Do not define BR_DOXYGEN_IGNORE: doing so changes declarations. Suppress
 * only the vendor-header undefined-macro diagnostic in strict Flipper SDKs. */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef"
#endif
#include <bearssl.h>
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif
