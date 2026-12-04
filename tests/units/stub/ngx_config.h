/*
 * Minimal stand-in for ngx_config.h, used only by the unit tests:
 * tests/units/units.c includes the module source with this directory
 * first on the include path.
 */

#ifndef NGX_CONFIG_STUB_INCLUDED
#define NGX_CONFIG_STUB_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char u_char;
typedef intptr_t      ngx_int_t;
typedef uintptr_t     ngx_uint_t;
typedef intptr_t      ngx_flag_t;

#endif /* NGX_CONFIG_STUB_INCLUDED */
