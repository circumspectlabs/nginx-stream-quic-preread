/*
 * Minimal stand-in for the nginx core API subset used by the module:
 * strings, memory, logging, configuration and module bookkeeping.
 * Only what the unit tests exercise behaves for real; the rest just
 * compiles.  Everything is inline: the unit binary is one file.
 */

#ifndef NGX_CORE_STUB_INCLUDED
#define NGX_CORE_STUB_INCLUDED

#include <ngx_config.h>
#include <stdarg.h>

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct ngx_log_s   ngx_log_t;
typedef struct ngx_pool_s  ngx_pool_t;
typedef struct ngx_conf_s  ngx_conf_t;
typedef struct ngx_module_s ngx_module_t;
typedef struct ngx_command_s ngx_command_t;

struct ngx_log_s {
    ngx_uint_t log_level;
};

struct ngx_pool_s {
    ngx_uint_t dummy; /* the stubs allocate with plain malloc */
};

struct ngx_conf_s {
    void        *ctx;
    ngx_pool_t  *pool;
};

/* return codes */
#define NGX_OK        0
#define NGX_ERROR    -1
#define NGX_AGAIN    -2
#define NGX_BUSY     -3
#define NGX_DONE     -4
#define NGX_DECLINED -5

/* log levels (values do not matter, only names) */
#define NGX_LOG_EMERG        0
#define NGX_LOG_ALERT        1
#define NGX_LOG_ERR          3
#define NGX_LOG_DEBUG        8
#define NGX_LOG_DEBUG_CORE   0x010
#define NGX_LOG_DEBUG_ALLOC  0x020
#define NGX_LOG_DEBUG_EVENT  0x040
#define NGX_LOG_DEBUG_HTTP   0x100
#define NGX_LOG_DEBUG_MAIL   0x200
#define NGX_LOG_DEBUG_STREAM 0x400

typedef int ngx_err_t;

/* debug logging is compiled out, like a production build without
 * --with-debug; keep the argument list in the macro so the call
 * sites stay valid */
#define ngx_log_debug0(level, log, err, fmt)       ((void) (log))
#define ngx_log_debug1(level, log, err, fmt, a1)     ((void) (log))
#define ngx_log_debug2(level, log, err, fmt, a1, a2) ((void) (log))
#define ngx_log_debug3(level, log, err, fmt, a1, a2, a3) \
                                                   ((void) (log))
#define ngx_log_debug4(level, log, err, fmt, a1, a2, a3, a4) \
                                                   ((void) (log))
#define ngx_log_debug5(level, log, err, fmt, a1, a2, a3, a4, a5) \
                                                   ((void) (log))
#define ngx_log_debug6(level, log, err, fmt, a1, a2, a3, a4, a5, a6) \
                                                   ((void) (log))
#define ngx_log_debug7(level, log, err, fmt, a1, a2, a3, a4, a5, a6, a7) \
                                                   ((void) (log))

static inline void
ngx_log_error(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list ap;

    (void) level;
    (void) log;
    (void) err;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* memory; every allocation records its size, so the tests and the
 * fuzzer can assert that malformed input never triggers an
 * allocation above the documented bounds, and every pointer lands
 * in a ledger, so a caller that emulates pool destruction (the
 * fuzzer) can free the whole pool the way nginx does */
extern size_t qp_peak_alloc;

#define NGX_POOL_LEDGER_MAX 65536
extern void *qp_pool_ledger[NGX_POOL_LEDGER_MAX];
extern size_t qp_pool_ledger_n;

static inline void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    (void) pool;
    if (size > qp_peak_alloc) {
        qp_peak_alloc = size;
    }
    p = malloc(size);
    if (p != NULL && qp_pool_ledger_n < NGX_POOL_LEDGER_MAX) {
        qp_pool_ledger[qp_pool_ledger_n++] = p;
    }
    return p;
}

static inline void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    (void) pool;
    if (size > qp_peak_alloc) {
        qp_peak_alloc = size;
    }
    p = malloc(size);
    if (p != NULL && qp_pool_ledger_n < NGX_POOL_LEDGER_MAX) {
        qp_pool_ledger[qp_pool_ledger_n++] = p;
    }
    return p;
}

static inline void *
ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    (void) pool;
    if (size > qp_peak_alloc) {
        qp_peak_alloc = size;
    }
    p = calloc(1, size);
    if (p != NULL && qp_pool_ledger_n < NGX_POOL_LEDGER_MAX) {
        qp_pool_ledger[qp_pool_ledger_n++] = p;
    }
    return p;
}

/* strings */
#define ngx_memcpy(dst, src, n) \
    (void) memcpy((void *) (dst), (const void *) (src), (size_t) (n))
#define ngx_memcmp(s1, s2, n) \
    memcmp((const void *) (s1), (const void *) (s2), (size_t) (n))
#define ngx_memset(buf, c, n) \
    (void) memset((void *) (buf), (int) (c), (size_t) (n))
#define ngx_cpymem(dst, src, n) \
    (((u_char *) memcpy((void *) (dst), (const void *) (src), (size_t) (n))) \
     + (n))
#define ngx_strlen(s)   strlen((const char *) (s))
#define ngx_min(a, b)   ((a) < (b) ? (a) : (b))

static inline u_char *
ngx_hex_dump(u_char *dst, const u_char *src, size_t len)
{
    static const u_char hex[] = "0123456789abcdef";

    while (len--) {
        *dst++ = hex[*src >> 4];
        *dst++ = hex[*src++ & 0xf];
    }

    return dst;
}

#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define ngx_null_string { 0, NULL }
#define ngx_str_set(str, text) \
    (str)->len = sizeof(text) - 1, (str)->data = (u_char *) text

/* configuration */
struct ngx_command_s {
    ngx_str_t   name;
    ngx_uint_t  type;
    char      *(*set)(struct ngx_conf_s *cf, struct ngx_command_s *cmd,
                      void *conf);
    ngx_uint_t  conf;
    ngx_uint_t  offset;
    void       *post;
};

#define ngx_null_command { ngx_null_string, 0, NULL, 0, 0, NULL }

#define NGX_CONF_UNSET    ((ngx_int_t) -1)
#define NGX_CONF_OK       NULL
#define NGX_CONF_ERROR    (char *) 1

#define ngx_conf_merge_value(conf, prev, def) \
    if (conf == NGX_CONF_UNSET) { \
        conf = (prev == NGX_CONF_UNSET) ? def : prev; \
    }

static inline char *
ngx_conf_set_flag_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    (void) cf; (void) cmd; (void) conf;
    return NGX_CONF_OK;
}

/* module bookkeeping */
struct ngx_module_s {
    ngx_uint_t  ctx_index;      /* NGX_MODULE_V1 starts here */
    ngx_uint_t  index;
    char       *name;
    ngx_uint_t  spare0;
    ngx_uint_t  spare1;
    ngx_uint_t  spare2;
    ngx_uint_t  spare3;
    ngx_uint_t  version;
    const char *signature;      /* NGX_MODULE_V1 ends here */
    void        *ctx;
    ngx_command_t *commands;
    ngx_uint_t  type;
    ngx_int_t  (*init_master)(ngx_log_t *log);
    ngx_int_t  (*init_module)(void *cycle);
    ngx_int_t  (*init_process)(void *cycle);
    ngx_int_t  (*init_thread)(void *cycle);
    void       (*exit_thread)(void *cycle);
    void       (*exit_process)(void *cycle);
    void       (*exit_master)(void *cycle);
    uintptr_t   spare_hook0;    /* NGX_MODULE_V1_PADDING */
    uintptr_t   spare_hook1;
    uintptr_t   spare_hook2;
    uintptr_t   spare_hook3;
    uintptr_t   spare_hook4;
    uintptr_t   spare_hook5;
    uintptr_t   spare_hook6;
    uintptr_t   spare_hook7;
};

#define NGX_MODULE_V1  0, 0, NULL, 0, 0, 0, 0, 0, NULL
#define NGX_MODULE_V1_PADDING  0, 0, 0, 0, 0, 0, 0, 0

#endif /* NGX_CORE_STUB_INCLUDED */
