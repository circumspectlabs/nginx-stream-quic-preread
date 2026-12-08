#ifndef QPR_NATIVE_H
#define QPR_NATIVE_H

/* Generated from the target source tree by config. Include before core.h:
 * core.h may itself include ngx_event_quic.h when HTTP/3 is enabled. */
#include <qpr_native_names.h>
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#if !(NGX_OPENSSL)
#error "quic preread requires an OpenSSL-enabled nginx build"
#endif

/* Do not define NGX_QUIC: it changes the host nginx ABI. Explicitly import
 * the native QUIC types even if nginx was configured without HTTP/3. */
#include <ngx_event_quic.h>
#include <ngx_event_quic_connection.h>

#endif
