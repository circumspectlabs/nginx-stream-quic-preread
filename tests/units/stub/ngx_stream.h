/*
 * Minimal stand-in for the nginx stream API subset used by the
 * module: session, connection and phase types, variables, and the
 * few core helpers the module calls.  Only what the unit tests
 * exercise behaves for real; the rest just compiles.
 */

#ifndef NGX_STREAM_STUB_INCLUDED
#define NGX_STREAM_STUB_INCLUDED

#include <ngx_core.h>
#include <sys/socket.h>

/* session finalization codes (values do not matter) */
#define NGX_STREAM_OK                    200
#define NGX_STREAM_FORBIDDEN             403
#define NGX_STREAM_INTERNAL_SERVER_ERROR 500
#define NGX_STREAM_BAD_REQUEST           400

/* phases */
#define NGX_STREAM_POST_ACCEPT_PHASE     0
#define NGX_STREAM_PREACCESS_PHASE       1
#define NGX_STREAM_ACCESS_PHASE          2
#define NGX_STREAM_SSL_PHASE             3
#define NGX_STREAM_PREREAD_PHASE         4
#define NGX_STREAM_CONTENT_PHASE         5
#define NGX_STREAM_LOG_PHASE             6

/* directive and module flags */
#define NGX_STREAM_MODULE               0x4e525453
#define NGX_STREAM_MAIN_CONF            0x02000000
#define NGX_STREAM_SRV_CONF             0x04000000
#define NGX_CONF_FLAG                   0x00000100
#define NGX_STREAM_MAIN_CONF_OFFSET     1
#define NGX_STREAM_SRV_CONF_OFFSET      3

typedef struct ngx_stream_session_s  ngx_stream_session_t;
typedef struct ngx_stream_variable_value_s  ngx_stream_variable_value_t;

typedef ngx_int_t (*ngx_stream_handler_pt)(ngx_stream_session_t *s);

/* buffers */
typedef struct {
    u_char  *pos;
    u_char  *last;
    u_char  *start;
    u_char  *end;
} ngx_buf_t;

typedef struct ngx_connection_s  ngx_connection_t;

struct ngx_connection_s {
    ngx_pool_t  *pool;
    ngx_log_t   *log;
    ngx_buf_t   *buffer;
    int          type;      /* SOCK_STREAM / SOCK_DGRAM */
};

/* the server context, as seen by ngx_stream_find_virtual_server() */
typedef struct {
    void  **srv_conf;
} ngx_stream_conf_ctx_t;

typedef struct {
    ngx_log_t              *error_log;
    ngx_stream_conf_ctx_t  *ctx;
    size_t                  preread_buffer_size;
} ngx_stream_core_srv_conf_t;

struct ngx_stream_session_s {
    ngx_connection_t  *connection;
    void              *ctx[8];
    void             **srv_conf;
    void             **main_conf;
    ngx_uint_t          phase_handler;
    ngx_uint_t          status;
};

static inline ngx_buf_t *
ngx_create_temp_buf(ngx_pool_t *pool, size_t size)
{
    ngx_buf_t *b = ngx_pcalloc(pool, sizeof(ngx_buf_t));

    if (b == NULL) {
        return NULL;
    }

    b->start = b->pos = b->last = ngx_palloc(pool, size);

    if (b->start == NULL) {
        return NULL;
    }

    b->end = b->start + size;
    return b;
}

/* variables */
struct ngx_stream_variable_value_s {
    ngx_uint_t  len;
    u_char     *data;
    ngx_uint_t  valid;
    ngx_uint_t  no_cacheable;
    ngx_uint_t  not_found;
};

typedef struct {
    ngx_str_t  name;
    ngx_int_t (*set_handler)(ngx_stream_session_t *s,
                             ngx_stream_variable_value_t *v, uintptr_t data);
    ngx_int_t (*get_handler)(ngx_stream_session_t *s,
                             ngx_stream_variable_value_t *v, uintptr_t data);
    uintptr_t   data;
    ngx_uint_t  flags;
    ngx_uint_t  index;
} ngx_stream_variable_t;

#define ngx_stream_null_variable { ngx_null_string, NULL, NULL, 0, 0, 0 }

/* phase engine, enough for ngx_stream_quic_preread_init() to compile */
typedef struct {
    void  *elts;
    ngx_uint_t  nelts;
    size_t  size;
    ngx_uint_t  nalloc;
} ngx_array_t;

static inline void *
ngx_array_push(ngx_array_t *a)
{
    (void) a;
    return NULL;
}

typedef struct {
    ngx_array_t  handlers;
} ngx_stream_phase_t;

typedef struct {
    ngx_stream_phase_t  phases[NGX_STREAM_LOG_PHASE + 1];
} ngx_stream_core_main_conf_t;

/* the module context type */
typedef struct {
    ngx_int_t (*preconfiguration)(ngx_conf_t *cf);
    ngx_int_t (*postconfiguration)(ngx_conf_t *cf);
    void     *(*create_main_conf)(ngx_conf_t *cf);
    char     *(*init_main_conf)(ngx_conf_t *cf, void *conf);
    void     *(*create_srv_conf)(ngx_conf_t *cf);
    char     *(*merge_srv_conf)(ngx_conf_t *cf, void *prev, void *conf);
} ngx_stream_module_t;

/* accessors, mirroring the real macros */
#define ngx_stream_get_module_ctx(s, module) \
    (s)->ctx[(module).ctx_index]
#define ngx_stream_set_ctx(s, c, module) \
    (s)->ctx[(module).ctx_index] = c
#define ngx_stream_get_module_srv_conf(s, module) \
    (s)->srv_conf[(module).ctx_index]
#define ngx_stream_conf_get_module_main_conf(cf, module) \
    ((void *) (cf)->ctx)

/* a dummy core module, referenced by name in the module source */
static ngx_module_t  ngx_stream_core_module = { NGX_MODULE_V1 };

/* core helpers the module calls; only linked in, never unit-tested */
static inline ngx_stream_variable_t *
ngx_stream_add_variable(ngx_conf_t *cf, ngx_str_t *name, ngx_uint_t flags)
{
    static ngx_stream_variable_t  dummy;

    (void) cf; (void) name; (void) flags;
    return &dummy;
}

static inline ngx_int_t
ngx_stream_validate_host(ngx_str_t *host, ngx_pool_t *pool, ngx_uint_t alloc)
{
    (void) host; (void) pool; (void) alloc;
    return NGX_DECLINED;
}

static inline ngx_int_t
ngx_stream_find_virtual_server(ngx_stream_session_t *s, ngx_str_t *host,
    ngx_stream_core_srv_conf_t **cscf)
{
    (void) s; (void) host; (void) cscf;
    return NGX_DECLINED;
}

static inline void
ngx_set_connection_log(ngx_connection_t *c, ngx_log_t *log)
{
    (void) c; (void) log;
}

#endif /* NGX_STREAM_STUB_INCLUDED */
