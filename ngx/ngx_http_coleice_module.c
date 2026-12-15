/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Coleice: a non-interactive browser challenge for nginx.
 *
 * This file is only the nginx glue: configuration, phase handlers and
 * responses. Cookies, request bodies, tokens and templates are parsed by the
 * Rust core (see coleice.h).
 *
 * Two handlers and a header filter:
 *
 *   - SERVER_REWRITE: the module's own endpoints under `coleice_path`
 *     (verify, the render beacon and static assets). They run before
 *     location matching, so site rewrites, try_files and access rules cannot
 *     break them.
 *
 *   - PREACCESS: the gate. Requests in locations with `coleice on` pass with
 *     a valid, unspent clearance cookie or a bypass; GET and HEAD requests
 *     otherwise get the challenge page and other methods get 403.
 *
 *   - Header filter (only with `coleice_zone`): counts the HTML pages each
 *     clearance receives, adds the render beacon, and spends clearances that
 *     exceed their budget or never render what they fetch.
 *
 * The request context lives in the request pool, not only in the module
 * context slot, so an internal redirect (try_files, error_page,
 * X-Accel-Redirect), which clears that slot, does not lose what the gate
 * decided.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <nginx.h>
#include <ngx_md5.h>

#include <openssl/rand.h>

#include "coleice.h"


#define NGX_HTTP_COLEICE_DEFAULT_PATH    "/_coleice/"
#define NGX_HTTP_COLEICE_DEFAULT_COOKIE  "coleice_clearance"

/* Memory-hard verification attempts per client address and window before
 * the verify endpoint answers 429 without doing any more. */
#define NGX_HTTP_COLEICE_VERIFY_LIMIT    20
#define NGX_HTTP_COLEICE_VERIFY_WINDOW   60

/* Size of the zone used when coleice_zone is not set (about 7,000 entries). */
#define NGX_HTTP_COLEICE_DEFAULT_ZONE    (1024 * 1024)

#define NGX_HTTP_COLEICE_MAX_TTL         (365 * 86400)

/* Largest reputation database read (real ones are tens of MiB). */
#define NGX_HTTP_COLEICE_REP_MAX         COLEICE_REP_MAX_BYTES

/* Age at which the reputation database is reported as stale. */
#define NGX_HTTP_COLEICE_REP_STALE       (7 * 86400)

#define NGX_HTTP_COLEICE_SECURE_OFF      0
#define NGX_HTTP_COLEICE_SECURE_ON       1
#define NGX_HTTP_COLEICE_SECURE_AUTO     2


typedef enum {
    NGX_HTTP_COLEICE_NONE = 0,
    NGX_HTTP_COLEICE_BYPASS,
    NGX_HTTP_COLEICE_PASS,
    NGX_HTTP_COLEICE_CHALLENGE,
    NGX_HTTP_COLEICE_DENY,
    NGX_HTTP_COLEICE_VERIFIED,
    NGX_HTTP_COLEICE_RETRY,
    NGX_HTTP_COLEICE_INVALID,
    NGX_HTTP_COLEICE_ASSET,
    NGX_HTTP_COLEICE_EXHAUSTED,
    NGX_HTTP_COLEICE_BEACON,
    NGX_HTTP_COLEICE_LIMITED
} ngx_http_coleice_result_e;


static ngx_str_t  ngx_http_coleice_results[] = {
    ngx_null_string,
    ngx_string("bypass"),
    ngx_string("pass"),
    ngx_string("challenge"),
    ngx_string("deny"),
    ngx_string("verified"),
    ngx_string("retry"),
    ngx_string("invalid"),
    ngx_string("asset"),
    ngx_string("exhausted"),
    ngx_string("beacon"),
    ngx_string("limited")
};


static ngx_str_t  ngx_http_coleice_probe_values[] = {
    ngx_null_string,
    ngx_string("ok"),
    ngx_string("mismatch")
};


static ngx_str_t  ngx_http_coleice_tls_values[] = {
    ngx_string("none"),
    ngx_string("other"),
    ngx_string("consistent"),
    ngx_string("mismatch")
};


/*
 * The ledger, in shared memory: one tree of entries of three kinds, each
 * kind in its own queue.
 *
 *   - clearances (metering), least recently used last;
 *   - verify-limit counters, one per client address, oldest window last;
 *   - marks of solved challenges, oldest last.
 *
 * Counters and marks are short-lived; their queues are in expiry order, so
 * expired ones are always found at the tail and reclaimed.
 */

typedef struct {
    ngx_rbtree_t               rbtree;
    ngx_rbtree_node_t          sentinel;
    ngx_queue_t                queue;   /* clearances */
    ngx_queue_t                lqueue;  /* verify-limit counters */
    ngx_queue_t                mqueue;  /* solved marks */
    time_t                     marks_lost;  /* until then, a mark pushed
                                               out while live may be
                                               asked for again */
} ngx_http_coleice_shctx_t;


/* What an entry may push out when memory is short. */
#define NGX_HTTP_COLEICE_EVICT_NONE      0
#define NGX_HTTP_COLEICE_EVICT_LIMITER   1  /* marks, then counters */
#define NGX_HTTP_COLEICE_EVICT_ANY       2  /* then clearances too */


/*
 * One entry, keyed by its id: a clearance's id, or for verify-limit state an
 * id derived from the client address or the challenge (`documents` counts
 * attempts, `expires` ends the window or the mark).
 */
typedef struct {
    ngx_rbtree_node_t          node;    /* key: first bytes of the id */
    ngx_queue_t                queue;   /* in one of the three queues */
    time_t                     expires;
    uint32_t                   documents;
    uint32_t                   beacons;
    ngx_uint_t                 spent;
    u_char                     id[COLEICE_CLEARANCE_ID_LEN];
} ngx_http_coleice_entry_t;


typedef struct {
    ngx_http_coleice_shctx_t  *sh;
    ngx_slab_pool_t           *shpool;
} ngx_http_coleice_ledger_t;


typedef struct {
    coleice_keys_t            *keys;
    ngx_shm_zone_t            *zone;
    ngx_str_t                  rep_path;
    time_t                     rep_refresh;
    ngx_int_t                  request_id_index;
    ngx_int_t                  http_cookie_index;
    ngx_int_t                  ssl_ciphers_index;
    ngx_int_t                  ssl_protocol_index;
    time_t                     max_ttl;   /* longest coleice_ttl of a
                                             gated location */
    unsigned                   zone_default:1;
    unsigned                   metering_warned:1;
} ngx_http_coleice_main_conf_t;


typedef struct {
    ngx_flag_t                 enable;
    ngx_http_complex_value_t  *difficulty;
    ngx_int_t                  cost;
    ngx_array_t               *bypass;
    ngx_int_t                  status;
    ngx_str_t                  tpl;
    ngx_uint_t                 budget;
    ngx_flag_t                 beacon;
    ngx_uint_t                 beacon_slack;

    /* http and server level only: the verify endpoint must agree. */
    time_t                     ttl;
    ngx_str_t                  cookie_name;
    ngx_uint_t                 cookie_secure;
    ngx_int_t                  v4_prefix;
    ngx_int_t                  v6_prefix;
    ngx_str_t                  path;
    ngx_flag_t                 enforce_probes;
    ngx_uint_t                 verify_limit;
    ngx_flag_t                 verify_origin;

    /* Not inherited: set on a server's own configuration when anything in
     * it has `coleice on`. Only such servers serve the endpoints. */
    ngx_flag_t                 gated;
} ngx_http_coleice_loc_conf_t;


typedef struct {
    ngx_uint_t                 result;
    ngx_uint_t                 probe;   /* 0 unknown, 1 ok, 2 mismatch */
    ngx_uint_t                 cleared;
    u_char                     id[COLEICE_CLEARANCE_ID_LEN];

    /* The metering policy of the location whose gate admitted the request;
     * after an internal redirect the response may come from another. */
    ngx_uint_t                 budget;
    ngx_flag_t                 beacon;
    ngx_uint_t                 beacon_slack;
    ngx_str_t                  path;
} ngx_http_coleice_ctx_t;


static ngx_int_t ngx_http_coleice_endpoint_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_coleice_gate_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_coleice_deny(ngx_http_request_t *r);
static ngx_int_t ngx_http_coleice_challenge(ngx_http_request_t *r,
    ngx_http_coleice_main_conf_t *mcf, ngx_http_coleice_loc_conf_t *lcf,
    ngx_uint_t difficulty, ngx_uint_t result);
static ngx_int_t ngx_http_coleice_asset(ngx_http_request_t *r,
    ngx_str_t *name);
static ngx_int_t ngx_http_coleice_verify(ngx_http_request_t *r);
static void ngx_http_coleice_verify_body(ngx_http_request_t *r);
static ngx_int_t ngx_http_coleice_verify_finish(ngx_http_request_t *r);

static ngx_int_t ngx_http_coleice_beacon(ngx_http_request_t *r);
static ngx_int_t ngx_http_coleice_header_filter(ngx_http_request_t *r);

static ngx_int_t ngx_http_coleice_result_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_coleice_id_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_coleice_probe_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_coleice_tls_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_coleice_rep_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_coleice_init_process(ngx_cycle_t *cycle);
static char *ngx_http_coleice_reputation(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_probes(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_memory(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_verify_limit(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);

static char *ngx_http_coleice_secret_file(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_template(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_cookie_name(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_bind_prefix(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_coleice_path(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);

static ngx_int_t ngx_http_coleice_add_variables(ngx_conf_t *cf);
static void *ngx_http_coleice_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_coleice_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_coleice_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_coleice_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_coleice_init(ngx_conf_t *cf);


static ngx_conf_num_bounds_t  ngx_http_coleice_status_bounds = {
    ngx_conf_check_num_bounds, 200, 599
};


static ngx_conf_enum_t  ngx_http_coleice_cookie_secure[] = {
    { ngx_string("off"), NGX_HTTP_COLEICE_SECURE_OFF },
    { ngx_string("on"), NGX_HTTP_COLEICE_SECURE_ON },
    { ngx_string("auto"), NGX_HTTP_COLEICE_SECURE_AUTO },
    { ngx_null_string, 0 }
};


static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;


static ngx_command_t  ngx_http_coleice_commands[] = {

    { ngx_string("coleice"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, enable),
      NULL },

    { ngx_string("coleice_secret_file"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_secret_file,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_difficulty"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_set_complex_value_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, difficulty),
      NULL },

    { ngx_string("coleice_memory"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_memory,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_bypass"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, bypass),
      NULL },

    { ngx_string("coleice_status"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, status),
      &ngx_http_coleice_status_bounds },

    { ngx_string("coleice_template"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_template,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_ttl"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, ttl),
      NULL },

    { ngx_string("coleice_cookie_name"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_cookie_name,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_cookie_secure"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, cookie_secure),
      &ngx_http_coleice_cookie_secure },

    { ngx_string("coleice_verify_limit"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_verify_limit,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_verify_origin"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, verify_origin),
      NULL },

    { ngx_string("coleice_bind_prefix"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE2,
      ngx_http_coleice_bind_prefix,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_path"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_path,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_probes"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_probes,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_reputation"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE12,
      ngx_http_coleice_reputation,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_coleice_zone,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("coleice_budget"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, budget),
      NULL },

    { ngx_string("coleice_beacon"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, beacon),
      NULL },

    { ngx_string("coleice_beacon_slack"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_coleice_loc_conf_t, beacon_slack),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_coleice_module_ctx = {
    ngx_http_coleice_add_variables,        /* preconfiguration */
    ngx_http_coleice_init,                 /* postconfiguration */

    ngx_http_coleice_create_main_conf,     /* create main configuration */
    ngx_http_coleice_init_main_conf,       /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_coleice_create_loc_conf,      /* create location configuration */
    ngx_http_coleice_merge_loc_conf        /* merge location configuration */
};


ngx_module_t  ngx_http_coleice_module = {
    NGX_MODULE_V1,
    &ngx_http_coleice_module_ctx,          /* module context */
    ngx_http_coleice_commands,             /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    ngx_http_coleice_init_process,         /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t  ngx_http_coleice_vars[] = {

    { ngx_string("coleice_result"), NULL,
      ngx_http_coleice_result_variable, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("coleice_clearance_id"), NULL,
      ngx_http_coleice_id_variable, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("coleice_probe"), NULL,
      ngx_http_coleice_probe_variable, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("coleice_tls"), NULL,
      ngx_http_coleice_tls_variable, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("coleice_asn"), NULL,
      ngx_http_coleice_rep_variable, 0, 0, 0 },

    { ngx_string("coleice_rep"), NULL,
      ngx_http_coleice_rep_variable, 1, 0, 0 },

    { ngx_string("coleice_score"), NULL,
      ngx_http_coleice_rep_variable, 2, 0, 0 },

      ngx_http_null_variable
};


/* Helpers */

static coleice_slice_t
ngx_http_coleice_slice(ngx_str_t *s)
{
    coleice_slice_t  out;

    out.data = s->data;
    out.len = s->len;

    return out;
}


static void *
ngx_http_coleice_alloc(void *pool, size_t size)
{
    return ngx_pnalloc(pool, size);
}


/* Marks the main request's context among the request pool's cleanups. */
static void
ngx_http_coleice_ctx_cleanup(void *data)
{
}


/*
 * The request's context, if any. Internal redirects clear the module
 * context slot; the main request's context is then found again in the
 * request pool, as ngx_http_realip_module does.
 */
static ngx_http_coleice_ctx_t *
ngx_http_coleice_find_ctx(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t      *cln;
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_coleice_module);

    if (ctx != NULL || r != r->main) {
        return ctx;
    }

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_coleice_ctx_cleanup) {
            ctx = cln->data;
            ngx_http_set_ctx(r, ctx, ngx_http_coleice_module);
            return ctx;
        }
    }

    return NULL;
}


static ngx_http_coleice_ctx_t *
ngx_http_coleice_get_ctx(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t      *cln;
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_coleice_find_ctx(r);

    if (ctx != NULL) {
        return ctx;
    }

    if (r != r->main) {
        /* Subrequests share the pool: never leave a marker for them. */
        ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_coleice_ctx_t));
        if (ctx == NULL) {
            return NULL;
        }

    } else {
        cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_coleice_ctx_t));
        if (cln == NULL) {
            return NULL;
        }

        ctx = cln->data;
        ngx_memzero(ctx, sizeof(ngx_http_coleice_ctx_t));
        cln->handler = ngx_http_coleice_ctx_cleanup;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_coleice_module);

    return ctx;
}


static void
ngx_http_coleice_set_result(ngx_http_request_t *r, ngx_uint_t result)
{
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_coleice_get_ctx(r);

    if (ctx != NULL) {
        ctx->result = result;
    }
}


static ngx_int_t
ngx_http_coleice_add_header(ngx_http_request_t *r, char *key, u_char *value,
    size_t len)
{
    ngx_table_elt_t  *h;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif
    h->key.data = (u_char *) key;
    h->key.len = ngx_strlen(key);
    h->value.data = value;
    h->value.len = len;

    return NGX_OK;
}


#define ngx_http_coleice_add_static(r, key, value)                            \
    ngx_http_coleice_add_header(r, key, (u_char *) value, sizeof(value) - 1)


static void
ngx_http_coleice_client(ngx_http_request_t *r,
    ngx_http_coleice_loc_conf_t *lcf, coleice_client_t *c)
{
    struct sockaddr  *sa;

    ngx_memzero(c, sizeof(coleice_client_t));

    sa = r->connection->sockaddr;

    switch (sa->sa_family) {

    case AF_INET:
        c->addr.data = (uint8_t *) &((struct sockaddr_in *) sa)->sin_addr;
        c->addr.len = 4;
        break;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        c->addr.data = ((struct sockaddr_in6 *) sa)->sin6_addr.s6_addr;
        c->addr.len = 16;
        break;
#endif

    default:
        break;
    }

    if (r->headers_in.user_agent) {
        c->user_agent = ngx_http_coleice_slice(&r->headers_in.user_agent->value);
    }

    c->host = ngx_http_coleice_slice(&r->headers_in.server);

    /* coleice_bind_prefix accepts 0-32 and 0-128 only, so these fit. */
    c->v4_prefix = (uint8_t) lcf->v4_prefix;
    c->v6_prefix = (uint8_t) lcf->v6_prefix;
}


/*
 * The next cookie that could be our clearance in a Cookie header (several
 * headers come joined with "; "): named exactly `name` (cookie names are
 * case-sensitive) with a value of a clearance's length. Every one is
 * returned, however many: a sibling host can set same-name cookies for the
 * parent domain, which browsers may send before ours. nginx's header size
 * limit bounds how many there can be, and each costs one MAC to check.
 */
static ngx_uint_t
ngx_http_coleice_next_cookie(u_char **pos, u_char *end, ngx_str_t *name,
    coleice_slice_t *value)
{
    u_char  *p, *start, *eq;

    p = *pos;

    while (p < end) {

        while (p < end && (*p == ' ' || *p == '\t' || *p == ';')) {
            p++;
        }

        start = p;

        while (p < end && *p != ';') {
            p++;
        }

        eq = ngx_strlchr(start, p, '=');

        if (eq == NULL
            || (size_t) (eq - start) != name->len
            || ngx_strncmp(start, name->data, name->len) != 0)
        {
            continue;
        }

        value->data = eq + 1;
        value->len = p - (eq + 1);

        while (value->len
               && (value->data[value->len - 1] == ' '
                   || value->data[value->len - 1] == '\t'))
        {
            value->len--;
        }

        if (value->len != COLEICE_CLEARANCE_LEN) {
            continue;
        }

        *pos = p;

        return 1;
    }

    *pos = end;

    return 0;
}


/* The difficulty this location asks for. */
static ngx_int_t
ngx_http_coleice_difficulty(ngx_http_request_t *r,
    ngx_http_coleice_loc_conf_t *lcf, ngx_uint_t *difficulty)
{
    ngx_int_t  n;
    ngx_str_t  value;

    *difficulty = COLEICE_DEFAULT_DIFFICULTY;

    if (lcf->difficulty == NULL) {
        return NGX_OK;
    }

    if (ngx_http_complex_value(r, lcf->difficulty, &value) != NGX_OK) {
        return NGX_ERROR;
    }

    n = ngx_atoi(value.data, value.len);

    if (n == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "coleice: invalid difficulty \"%V\", using %d",
                      &value, COLEICE_DEFAULT_DIFFICULTY);
        return NGX_OK;
    }

    *difficulty = (ngx_uint_t) ngx_min(n, COLEICE_MAX_DIFFICULTY);

    return NGX_OK;
}


/*
 * Whether a valid clearance meets this location's own policy. Every server
 * block of an http block shares the keys, and any of them may have issued
 * it, under its own coleice_ttl and coleice_probes, for a challenge of its
 * own difficulty and memory cost.
 */
static ngx_uint_t
ngx_http_coleice_clearance_fits(ngx_http_coleice_loc_conf_t *lcf,
    coleice_clearance_t *info, uint64_t now, ngx_uint_t difficulty)
{
    if (now >= info->issued_at + (uint64_t) lcf->ttl) {
        return 0;
    }

    if (lcf->enforce_probes && !(info->flags & COLEICE_FLAG_PROBES_OK)) {
        return 0;
    }

    return info->difficulty >= difficulty
           && (ngx_int_t) info->cost >= lcf->cost;
}


/*
 * Send a complete response. `type` may include parameters
 * ("text/html; charset=utf-8"); nginx then adds no charset of its own.
 */
static ngx_int_t
ngx_http_coleice_send(ngx_http_request_t *r, ngx_uint_t status,
    coleice_slice_t type, const u_char *body, size_t len)
{
    u_char       *semi;
    ngx_int_t     rc;
    ngx_buf_t    *b;
    ngx_chain_t   out;

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    r->headers_out.status = status;
    r->headers_out.content_length_n = len;

    if (type.len) {
        r->headers_out.content_type.data = (u_char *) type.data;
        r->headers_out.content_type.len = type.len;
        semi = ngx_strlchr((u_char *) type.data, (u_char *) type.data + type.len,
                           ';');
        r->headers_out.content_type_len = semi ? (size_t) (semi - type.data)
                                               : type.len;
        r->headers_out.content_type_lowcase = NULL;
    }

    if (len == 0) {
        r->header_only = 1;
    }

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_ERROR;
    }

    b->pos = (u_char *) body;
    b->last = (u_char *) body + len;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/* The ledger */

static ngx_rbtree_key_t
ngx_http_coleice_ledger_key(u_char *id)
{
    return ((ngx_rbtree_key_t) id[0] << 24) | ((ngx_rbtree_key_t) id[1] << 16)
           | ((ngx_rbtree_key_t) id[2] << 8) | id[3];
}


static void
ngx_http_coleice_ledger_free(ngx_http_coleice_ledger_t *lg,
    ngx_http_coleice_entry_t *e)
{
    ngx_queue_remove(&e->queue);
    ngx_rbtree_delete(&lg->sh->rbtree, &e->node);
    ngx_slab_free_locked(lg->shpool, e);
}


static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_tail(ngx_queue_t *q)
{
    if (ngx_queue_empty(q)) {
        return NULL;
    }

    return ngx_queue_data(ngx_queue_last(q), ngx_http_coleice_entry_t, queue);
}


/*
 * Reclaim expired entries from the tails of all three queues (a few, so the
 * work per call stays bounded while reclaiming faster than entries are
 * added); then, unless `evict` is NONE, drop one live entry: the oldest
 * mark, else the oldest counter, else (with ANY) the least recently used
 * clearance. Called with the lock held.
 */
static void
ngx_http_coleice_ledger_expire(ngx_http_coleice_ledger_t *lg, ngx_uint_t evict)
{
    time_t                     now;
    ngx_uint_t                 n, i, found;
    ngx_queue_t               *queues[3];
    ngx_http_coleice_entry_t  *e;

    now = ngx_time();

    queues[0] = &lg->sh->mqueue;
    queues[1] = &lg->sh->lqueue;
    queues[2] = &lg->sh->queue;

    for (n = 0; n < 8; n++) {
        found = 0;

        for (i = 0; i < 3; i++) {
            e = ngx_http_coleice_ledger_tail(queues[i]);

            if (e != NULL && e->expires <= now) {
                ngx_http_coleice_ledger_free(lg, e);
                found = 1;
                break;
            }
        }

        if (!found) {
            break;
        }
    }

    if (evict == NGX_HTTP_COLEICE_EVICT_NONE) {
        return;
    }

    for (i = 0; i < 3; i++) {
        if (i == 2 && evict != NGX_HTTP_COLEICE_EVICT_ANY) {
            return;
        }

        e = ngx_http_coleice_ledger_tail(queues[i]);

        if (e != NULL) {
            if (i == 0 && e->expires > lg->sh->marks_lost) {
                /* Its challenge may still be posted: see verify_solved. */
                lg->sh->marks_lost = e->expires;
            }

            ngx_http_coleice_ledger_free(lg, e);
            return;
        }
    }
}


/*
 * Search a subtree for an id. ngx_rbtree_insert_value() puts equal keys to
 * the right, but rotations can then move them to the left of each other, so
 * on an equal key both sides are searched. Keys are 32 random bits, so that
 * is rare and shallow.
 */
static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_search(ngx_rbtree_node_t *node,
    ngx_rbtree_node_t *sentinel, ngx_rbtree_key_t key, u_char *id)
{
    ngx_http_coleice_entry_t  *e;

    while (node != sentinel) {

        if (key < node->key) {
            node = node->left;
            continue;
        }

        if (key > node->key) {
            node = node->right;
            continue;
        }

        e = (ngx_http_coleice_entry_t *) node;

        if (ngx_memcmp(id, e->id, COLEICE_CLEARANCE_ID_LEN) == 0) {
            return e;
        }

        e = ngx_http_coleice_ledger_search(node->left, sentinel, key, id);
        if (e != NULL) {
            return e;
        }

        node = node->right;
    }

    return NULL;
}


/* Find an entry of any kind. Called with the lock held. */
static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_lookup(ngx_http_coleice_ledger_t *lg, u_char *id)
{
    return ngx_http_coleice_ledger_search(lg->sh->rbtree.root,
                                          lg->sh->rbtree.sentinel,
                                          ngx_http_coleice_ledger_key(id), id);
}


/* Find a clearance's entry and mark it recently used. Called with the lock
 * held. */
static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_find(ngx_http_coleice_ledger_t *lg, u_char *id)
{
    ngx_http_coleice_entry_t  *e;

    e = ngx_http_coleice_ledger_lookup(lg, id);

    if (e != NULL) {
        ngx_queue_remove(&e->queue);
        ngx_queue_insert_head(&lg->sh->queue, &e->queue);
    }

    return e;
}


/*
 * Add an entry at the head of queue `q`. When memory is short, entries are
 * pushed out as `evict` allows. Called with the lock held. NULL if out of
 * memory.
 */
static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_add(ngx_http_coleice_ledger_t *lg, u_char *id,
    time_t expires, ngx_queue_t *q, ngx_uint_t evict)
{
    ngx_http_coleice_entry_t  *e;

    ngx_http_coleice_ledger_expire(lg, NGX_HTTP_COLEICE_EVICT_NONE);

    e = ngx_slab_alloc_locked(lg->shpool, sizeof(ngx_http_coleice_entry_t));

    if (e == NULL) {
        if (evict == NGX_HTTP_COLEICE_EVICT_NONE) {
            return NULL;
        }

        ngx_http_coleice_ledger_expire(lg, evict);

        e = ngx_slab_alloc_locked(lg->shpool, sizeof(ngx_http_coleice_entry_t));
        if (e == NULL) {
            return NULL;
        }
    }

    ngx_memzero(e, sizeof(ngx_http_coleice_entry_t));
    ngx_memcpy(e->id, id, COLEICE_CLEARANCE_ID_LEN);
    e->expires = expires;
    e->node.key = ngx_http_coleice_ledger_key(id);

    ngx_rbtree_insert(&lg->sh->rbtree, &e->node);
    ngx_queue_insert_head(q, &e->queue);

    return e;
}


/*
 * Find a clearance's entry, creating it if `expires` (the clearance's own
 * expiry) is non-zero. Called with the lock held. NULL if absent or out of
 * memory.
 *
 * A clearance's id is its challenge's nonce, and the same solution may be
 * posted again while the challenge is fresh: later clearances with the same
 * id expire up to CHALLENGE_TTL + CLOCK_SKEW after this one. The entry, and
 * so what has been counted against it, lives at least that long.
 */
static ngx_http_coleice_entry_t *
ngx_http_coleice_ledger_get(ngx_http_coleice_ledger_t *lg, u_char *id,
    time_t expires)
{
    ngx_http_coleice_entry_t  *e;

    if (expires != 0) {
        expires += COLEICE_CHALLENGE_TTL + COLEICE_CLOCK_SKEW;
    }

    e = ngx_http_coleice_ledger_find(lg, id);

    if (e != NULL) {
        if (expires > e->expires) {
            e->expires = expires;
        }

        return e;
    }

    if (expires == 0) {
        return NULL;
    }

    return ngx_http_coleice_ledger_add(lg, id, expires, &lg->sh->queue,
                                       NGX_HTTP_COLEICE_EVICT_ANY);
}


/* The ledger id under which the verify limit counts a client's attempts:
 * its IPv4 address or IPv6 /64. */
static void
ngx_http_coleice_limit_id(ngx_http_request_t *r, u_char *id)
{
    ngx_md5_t             md5;
    struct sockaddr      *sa;
#if (NGX_HAVE_INET6)
    struct sockaddr_in6  *sin6;
#endif

    ngx_md5_init(&md5);
    ngx_md5_update(&md5, "coleice/verify-limit", sizeof("coleice/verify-limit") - 1);

    sa = r->connection->sockaddr;

    switch (sa->sa_family) {

    case AF_INET:
        ngx_md5_update(&md5, &((struct sockaddr_in *) sa)->sin_addr, 4);
        break;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        sin6 = (struct sockaddr_in6 *) sa;

        /* An IPv4 client on a dual-stack listener: its IPv4 address, the
         * same bucket as on an IPv4 listener (as core/src/client.rs does). */
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            ngx_md5_update(&md5, &sin6->sin6_addr.s6_addr[12], 4);
            break;
        }

        ngx_md5_update(&md5, sin6->sin6_addr.s6_addr, 8);
        break;
#endif

    default:
        break;
    }

    ngx_md5_final(id, &md5);
}


/*
 * The verify limit. A verification costs the server a memory-hard
 * proof-of-work attempt; a fresh, right solution costs its client far more,
 * so those are free. What is counted, per client address and window, is
 * every attempt that is not: wrong solutions, and right ones posted again.
 *
 * Every attempt is counted before it is made, atomically under the zone
 * lock (so requests arriving together, in any worker, cannot slip past);
 * the first right solution of a challenge then gets its count back.
 *
 * Counters and the marks of solved challenges share the zone with
 * clearances, in queues of their own, ordered by expiry (see the ledger).
 * Expired ones are reclaimed as soon as anything is added; when memory is
 * still short they push out each other (marks first), never a clearance.
 * A mark pushed out while its challenge can still be posted must not let
 * that challenge be given back again: until every such mark would have
 * expired, no attempt is given back (fresh right solutions count too).
 * When no counter can be stored at all (the zone full of live clearances),
 * the limit fails open.
 */

/* When this worker last said the zone had no room for a counter. */
static time_t  ngx_http_coleice_nomem_logged;


/* The client's counter, creating it if `create`. Called with the lock held. */
static ngx_http_coleice_entry_t *
ngx_http_coleice_limit_entry(ngx_http_coleice_ledger_t *lg, u_char *id,
    time_t now, ngx_uint_t create)
{
    ngx_http_coleice_entry_t  *e;

    e = ngx_http_coleice_ledger_lookup(lg, id);

    if (e != NULL && e->expires <= now) {
        /* A new window: it now expires last. */
        e->documents = 0;
        e->expires = now + NGX_HTTP_COLEICE_VERIFY_WINDOW;
        ngx_queue_remove(&e->queue);
        ngx_queue_insert_head(&lg->sh->lqueue, &e->queue);
    }

    if (e == NULL && create) {
        e = ngx_http_coleice_ledger_add(lg, id,
                                        now + NGX_HTTP_COLEICE_VERIFY_WINDOW,
                                        &lg->sh->lqueue,
                                        NGX_HTTP_COLEICE_EVICT_LIMITER);
    }

    return e;
}


/*
 * Whether this client is at its limit. With `take`, atomically check and
 * count one more attempt; without, only check.
 */
static ngx_uint_t
ngx_http_coleice_verify_limited(ngx_http_request_t *r,
    ngx_http_coleice_main_conf_t *mcf, ngx_http_coleice_loc_conf_t *lcf,
    ngx_uint_t take)
{
    ngx_uint_t                  over;
    ngx_http_coleice_entry_t   *e;
    ngx_http_coleice_ledger_t  *lg;
    u_char                      id[COLEICE_CLEARANCE_ID_LEN];

    if (mcf->zone == NULL || lcf->verify_limit == 0) {
        return 0;
    }

    ngx_http_coleice_limit_id(r, id);

    lg = mcf->zone->data;

    ngx_shmtx_lock(&lg->shpool->mutex);

    e = ngx_http_coleice_limit_entry(lg, id, ngx_time(), take);

    over = (e != NULL && e->documents >= lcf->verify_limit);

    if (e != NULL && take && !over) {
        e->documents++;
    }

    ngx_shmtx_unlock(&lg->shpool->mutex);

    if (e == NULL && take && ngx_time() - ngx_http_coleice_nomem_logged >= 60) {
        ngx_http_coleice_nomem_logged = ngx_time();
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "coleice: the ledger zone is full of clearances, so "
                      "the verify limit is not applied; make \"coleice_zone\" "
                      "larger");
    }

    return over;
}


/*
 * A right solution was accepted. If it is the first for its challenge, give
 * the attempt back: mark the challenge solved and uncount it. Posting it
 * again then counts. If the mark cannot be stored, or a live mark has been
 * pushed out recently (it could have been this challenge's), the attempt
 * stays counted.
 */
static void
ngx_http_coleice_verify_solved(ngx_http_request_t *r,
    ngx_http_coleice_main_conf_t *mcf, ngx_http_coleice_loc_conf_t *lcf,
    u_char *challenge)
{
    time_t                      now;
    ngx_md5_t                   md5;
    ngx_http_coleice_entry_t   *e;
    ngx_http_coleice_ledger_t  *lg;
    u_char                      id[COLEICE_CLEARANCE_ID_LEN];
    u_char                      mark[COLEICE_CLEARANCE_ID_LEN];

    if (mcf->zone == NULL || lcf->verify_limit == 0) {
        return;
    }

    ngx_md5_init(&md5);
    ngx_md5_update(&md5, "coleice/solved", sizeof("coleice/solved") - 1);
    ngx_md5_update(&md5, challenge, COLEICE_CLEARANCE_ID_LEN);
    ngx_md5_final(mark, &md5);

    ngx_http_coleice_limit_id(r, id);

    lg = mcf->zone->data;
    now = ngx_time();

    ngx_shmtx_lock(&lg->shpool->mutex);

    if (ngx_http_coleice_ledger_lookup(lg, mark) == NULL
        && lg->sh->marks_lost <= now
        && ngx_http_coleice_ledger_add(lg, mark,
                                       now + COLEICE_CHALLENGE_TTL
                                       + COLEICE_CLOCK_SKEW,
                                       &lg->sh->mqueue,
                                       NGX_HTTP_COLEICE_EVICT_LIMITER)
           != NULL)
    {
        e = ngx_http_coleice_limit_entry(lg, id, now, 0);
        if (e != NULL && e->documents > 0) {
            e->documents--;
        }
    }

    ngx_shmtx_unlock(&lg->shpool->mutex);
}


/* Whether a clearance has been spent; registers it if new. */
static ngx_uint_t
ngx_http_coleice_ledger_spent(ngx_http_coleice_main_conf_t *mcf, u_char *id,
    time_t expires)
{
    ngx_uint_t                  spent;
    ngx_http_coleice_entry_t   *e;
    ngx_http_coleice_ledger_t  *lg;

    lg = mcf->zone->data;

    ngx_shmtx_lock(&lg->shpool->mutex);

    e = ngx_http_coleice_ledger_get(lg, id, expires);
    spent = (e != NULL && e->spent);

    ngx_shmtx_unlock(&lg->shpool->mutex);

    /* Out of memory: fail open, the clearance itself is still valid. */

    return spent;
}


static ngx_int_t
ngx_http_coleice_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_coleice_ledger_t  *octx = data;

    size_t                      len;
    ngx_http_coleice_ledger_t  *ctx;

    ctx = shm_zone->data;

    if (octx) {
        ctx->sh = octx->sh;
        ctx->shpool = octx->shpool;
        return NGX_OK;
    }

    ctx->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        ctx->sh = ctx->shpool->data;
        return NGX_OK;
    }

    ctx->sh = ngx_slab_alloc(ctx->shpool, sizeof(ngx_http_coleice_shctx_t));
    if (ctx->sh == NULL) {
        return NGX_ERROR;
    }

    ctx->shpool->data = ctx->sh;

    ngx_rbtree_init(&ctx->sh->rbtree, &ctx->sh->sentinel,
                    ngx_rbtree_insert_value);
    ngx_queue_init(&ctx->sh->queue);
    ngx_queue_init(&ctx->sh->lqueue);
    ngx_queue_init(&ctx->sh->mqueue);
    ctx->sh->marks_lost = 0;

    len = sizeof(" in coleice zone \"\"") + shm_zone->shm.name.len;

    ctx->shpool->log_ctx = ngx_slab_alloc(ctx->shpool, len);
    if (ctx->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(ctx->shpool->log_ctx, " in coleice zone \"%V\"%Z",
                &shm_zone->shm.name);

    ctx->shpool->log_nomem = 0;

    return NGX_OK;
}


/* The module's own endpoints */

static ngx_int_t
ngx_http_coleice_endpoint_handler(ngx_http_request_t *r)
{
    ngx_str_t                      name;
    ngx_http_coleice_loc_conf_t   *lcf;
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_coleice_module);

    if (mcf->keys == NULL
        || !lcf->gated
        || r != r->main
        || r->uri.len <= lcf->path.len
        || ngx_strncmp(r->uri.data, lcf->path.data, lcf->path.len) != 0)
    {
        return NGX_DECLINED;
    }

    /*
     * These URIs are ours: our refusals (404, 405, 403, 413, 429...) use
     * nginx's built-in pages, since a server-level error_page would hand
     * the request, method and body included, to a location no gate has
     * checked.
     */
    r->error_page = 1;

    name.data = r->uri.data + lcf->path.len;
    name.len = r->uri.len - lcf->path.len;

    if (name.len == sizeof("verify") - 1
        && ngx_strncmp(name.data, "verify", sizeof("verify") - 1) == 0)
    {
        return ngx_http_coleice_verify(r);
    }

    if (name.len > sizeof("b/.css") - 1
        && ngx_strncmp(name.data, "b/", 2) == 0
        && ngx_strncmp(name.data + name.len - 4, ".css", 4) == 0)
    {
        return ngx_http_coleice_beacon(r);
    }

    return ngx_http_coleice_asset(r, &name);
}


static ngx_int_t
ngx_http_coleice_asset(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_int_t         rc;
    coleice_slice_t   csp;
    coleice_asset_t   asset;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    if (!coleice_asset_find(ngx_http_coleice_slice(name), &asset)) {
        return NGX_HTTP_NOT_FOUND;
    }

    ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_ASSET);

    csp = coleice_asset_csp();

    if (ngx_http_coleice_add_static(r, "Cache-Control",
                                    "public, max-age=31536000, immutable")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "X-Content-Type-Options", "nosniff")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "Cross-Origin-Resource-Policy",
                                       "same-origin")
           != NGX_OK
        || ngx_http_coleice_add_header(r, "Content-Security-Policy",
                                       (u_char *) csp.data, csp.len)
           != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ngx_http_coleice_send(r, NGX_HTTP_OK, asset.content_type,
                               asset.body.data, asset.body.len);

    ngx_http_finalize_request(r, rc);

    return NGX_DONE;
}


/* A request header by name, or NULL. */
static ngx_table_elt_t *
ngx_http_coleice_header_in(ngx_http_request_t *r, char *name, size_t len)
{
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                return NULL;
            }

            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == len
            && ngx_strncasecmp(h[i].key.data, (u_char *) name, len) == 0)
        {
            return &h[i];
        }
    }
}


/*
 * Whether a browser says this request comes from another origin:
 * Sec-Fetch-Site other than "same-origin" (sent in secure contexts), or else
 * an Origin whose host and port are not the request's Host. Clients that
 * send neither (not browsers) are not judged here.
 */
static ngx_uint_t
ngx_http_coleice_cross_origin(ngx_http_request_t *r)
{
    u_char           *p, *end;
    ngx_table_elt_t  *h;

    h = ngx_http_coleice_header_in(r, "Sec-Fetch-Site",
                                   sizeof("Sec-Fetch-Site") - 1);

    if (h != NULL) {
        return h->value.len != sizeof("same-origin") - 1
               || ngx_strncasecmp(h->value.data, (u_char *) "same-origin",
                                  h->value.len) != 0;
    }

    h = ngx_http_coleice_header_in(r, "Origin", sizeof("Origin") - 1);

    if (h == NULL) {
        return 0;
    }

    end = h->value.data + h->value.len;
    p = ngx_strlcasestrn(h->value.data, end, (u_char *) "://", 3 - 1);

    if (p == NULL || r->headers_in.host == NULL) {
        return 1;   /* "null" and anything else that is not an origin */
    }

    p += 3;

    return (size_t) (end - p) != r->headers_in.host->value.len
           || ngx_strncasecmp(p, r->headers_in.host->value.data, end - p) != 0;
}


/*
 * The render beacon. Pages served under a clearance carry
 * `Link: <.../b/N.css>; rel=preload; as=style`; browsers fetch it, HTTP
 * clients that only want the HTML don't. Each fetch credits the clearance.
 */
static ngx_int_t
ngx_http_coleice_beacon(ngx_http_request_t *r)
{
    u_char                        *p;
    ngx_int_t                      rc;
    ngx_uint_t                     i, n;
    coleice_slice_t                cookie;
    coleice_client_t               client;
    coleice_clearance_t            info;
    ngx_http_coleice_entry_t      *e;
    ngx_http_coleice_ledger_t     *lg;
    ngx_http_variable_value_t     *vv;
    ngx_http_coleice_loc_conf_t   *lcf;
    ngx_http_coleice_main_conf_t  *mcf;
    u_char                         credited[16][COLEICE_CLEARANCE_ID_LEN];

    static const coleice_slice_t  css_type = {
        (const uint8_t *) "text/css; charset=utf-8",
        sizeof("text/css; charset=utf-8") - 1
    };

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_coleice_module);

    ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_BEACON);

    vv = ngx_http_get_indexed_variable(r, mcf->http_cookie_index);

    if (mcf->zone && vv != NULL && !vv->not_found && vv->len) {
        ngx_http_coleice_client(r, lcf, &client);

        p = vv->data;
        n = 0;

        while (ngx_http_coleice_next_cookie(&p, vv->data + vv->len,
                                            &lcf->cookie_name, &cookie))
        {
            if (!coleice_clearance_check(mcf->keys, &client, cookie,
                                         (uint64_t) ngx_time(), &info))
            {
                continue;
            }

            /* Every valid clearance sent is credited (each at most up to
             * its own page count), so the one being metered is, whichever
             * comes first; but each once per fetch, however many copies
             * are sent (of the first 16 different ones; real browsers
             * send one or two). */

            for (i = 0; i < n; i++) {
                if (ngx_memcmp(credited[i], info.id, COLEICE_CLEARANCE_ID_LEN)
                    == 0)
                {
                    break;
                }
            }

            if (i < n) {
                continue;
            }

            if (n < 16) {
                ngx_memcpy(credited[n++], info.id, COLEICE_CLEARANCE_ID_LEN);
            }

            lg = mcf->zone->data;

            ngx_shmtx_lock(&lg->shpool->mutex);

            e = ngx_http_coleice_ledger_get(lg, info.id, 0);
            if (e != NULL && e->beacons < e->documents) {
                e->beacons++;
            }

            ngx_shmtx_unlock(&lg->shpool->mutex);
        }
    }

    if (ngx_http_coleice_add_static(r, "Cache-Control", "no-store")
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ngx_http_coleice_send(r, NGX_HTTP_OK, css_type, NULL, 0);

    ngx_http_finalize_request(r, rc);

    return NGX_DONE;
}


static ngx_int_t
ngx_http_coleice_verify(ngx_http_request_t *r)
{
    ngx_int_t                      rc;
    ngx_http_coleice_loc_conf_t   *lcf;
    ngx_http_coleice_main_conf_t  *mcf;

    if (r->method != NGX_HTTP_POST) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_coleice_module);

    /*
     * The solver posts from its own page. A post a browser marks as coming
     * from elsewhere is refused unheard, so a third-party page cannot spend
     * its visitors' verify limit (nor anything else here).
     */

    if (lcf->verify_origin && ngx_http_coleice_cross_origin(r)) {
        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_INVALID);
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "coleice: verification refused: cross-origin post");
        return NGX_HTTP_FORBIDDEN;
    }

    if (r->headers_in.content_length_n > COLEICE_MAX_VERIFY_BODY) {
        return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
    }

    /*
     * Each verification can cost a memory-hard attempt, and this endpoint
     * runs before nginx's own limit_req and limit_conn could see it. A
     * client over its limit is turned away before its body is read; the
     * attempt itself is counted, atomically, just before the work.
     */

    if (ngx_http_coleice_verify_limited(r, mcf, lcf, 0)) {
        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_LIMITED);

        if (ngx_http_coleice_add_static(r, "Retry-After", "60") != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        return NGX_HTTP_TOO_MANY_REQUESTS;
    }

    rc = ngx_http_read_client_request_body(r, ngx_http_coleice_verify_body);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    ngx_http_finalize_request(r, NGX_DONE);

    return NGX_DONE;
}


static void
ngx_http_coleice_verify_body(ngx_http_request_t *r)
{
    ngx_http_finalize_request(r, ngx_http_coleice_verify_finish(r));
}


static ngx_int_t
ngx_http_coleice_verify_finish(ngx_http_request_t *r)
{
    int                            rc;
    u_char                        *p, *last;
    size_t                         len;
    uint8_t                        probes_ok;
    uint64_t                       now;
    ngx_int_t                      work;
    ngx_buf_t                     *b;
    ngx_chain_t                   *cl;
    coleice_buf_t                  cookie, location;
    coleice_slice_t                body, reason;
    coleice_client_t               client;
    ngx_http_coleice_ctx_t        *ctx;
    ngx_http_coleice_loc_conf_t   *lcf;
    ngx_http_coleice_main_conf_t  *mcf;
    u_char                         challenge[COLEICE_CLEARANCE_ID_LEN];

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_coleice_module);

    len = 0;

    if (r->request_body) {
        for (cl = r->request_body->bufs; cl; cl = cl->next) {
            b = cl->buf;

            /* The zero-size buffer that ends a chunked body. */
            if (ngx_buf_special(b)) {
                continue;
            }

            if (b->in_file || !ngx_buf_in_memory(b)) {
                return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
            }

            len += b->last - b->pos;

            if (len > COLEICE_MAX_VERIFY_BODY) {
                return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
            }
        }
    }

    p = ngx_pnalloc(r->pool, len ? len : 1);
    if (p == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    body.data = p;
    body.len = len;

    if (r->request_body) {
        for (cl = r->request_body->bufs; cl; cl = cl->next) {
            if (!ngx_buf_special(cl->buf)) {
                p = ngx_cpymem(p, cl->buf->pos, cl->buf->last - cl->buf->pos);
            }
        }
    }

    ngx_http_coleice_client(r, lcf, &client);

    ngx_memzero(&cookie, sizeof(coleice_buf_t));
    ngx_memzero(&location, sizeof(coleice_buf_t));
    ngx_memzero(&reason, sizeof(coleice_slice_t));

    probes_ok = 0;
    now = (uint64_t) ngx_time();

    /*
     * Count a memory-hard attempt before making it (see the verify limit).
     * Posts that fail a cheap check cost nothing and are not counted.
     */

    work = coleice_verify_needs_work(mcf->keys, &client, body, now, challenge);

    if (work && ngx_http_coleice_verify_limited(r, mcf, lcf, 1)) {
        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_LIMITED);

        if (ngx_http_coleice_add_static(r, "Retry-After", "60") != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        return NGX_HTTP_TOO_MANY_REQUESTS;
    }

    rc = coleice_verify(mcf->keys, &client, body, now,
                        (uint64_t) lcf->ttl, (uint8_t) lcf->enforce_probes,
                        ngx_http_coleice_alloc, r->pool,
                        &cookie, &location, &probes_ok, &reason);

    switch (rc) {

    case COLEICE_OK:
        if (work) {
            ngx_http_coleice_verify_solved(r, mcf, lcf, challenge);
        }

        len = lcf->cookie_name.len + 1 + cookie.len
              + sizeof("; Path=/; Max-Age=") - 1 + NGX_TIME_T_LEN
              + sizeof("; HttpOnly; SameSite=Lax; Secure") - 1;

        p = ngx_pnalloc(r->pool, len);
        if (p == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        last = ngx_sprintf(p, "%V=%*s; Path=/; Max-Age=%T; HttpOnly; SameSite=Lax",
                           &lcf->cookie_name, cookie.len, cookie.data,
                           lcf->ttl);

        if (lcf->cookie_secure == NGX_HTTP_COLEICE_SECURE_ON
#if (NGX_HTTP_SSL)
            || (lcf->cookie_secure == NGX_HTTP_COLEICE_SECURE_AUTO
                && r->connection->ssl)
#endif
           )
        {
            last = ngx_cpymem(last, "; Secure", sizeof("; Secure") - 1);
        }

        if (ngx_http_coleice_add_header(r, "Set-Cookie", p, last - p)
            != NGX_OK)
        {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_VERIFIED);
        ctx = ngx_http_coleice_get_ctx(r);
        if (ctx != NULL) {
            ctx->probe = probes_ok ? 1 : 2;
        }
        break;

    case COLEICE_RETRY:
        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_RETRY);
        break;

    case COLEICE_INVALID:
        ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_INVALID);
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "coleice: verification refused: %*s",
                      reason.len, reason.data);
        return NGX_HTTP_FORBIDDEN;

    default:
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "coleice: verification failed");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /*
     * A relative Location, emitted as is: nginx's absolute_redirect would
     * otherwise rebuild it from its own idea of the scheme and port, which
     * is wrong behind a TLS-terminating proxy.
     */

    if (ngx_http_coleice_add_header(r, "Location", location.data,
                                    location.len)
           != NGX_OK
        || ngx_http_coleice_add_static(r, "Cache-Control", "no-store")
           != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return ngx_http_coleice_send(r, NGX_HTTP_SEE_OTHER,
                                 (coleice_slice_t) { NULL, 0 }, NULL, 0);
}


/* The gate */

static ngx_int_t
ngx_http_coleice_gate_handler(ngx_http_request_t *r)
{
    u_char                        *p;
    uint64_t                       now;
    time_t                         expires;
    ngx_uint_t                     spent, difficulty;
    coleice_slice_t                cookie;
    coleice_client_t               client;
    coleice_clearance_t            info;
    ngx_http_coleice_ctx_t        *ctx;
    ngx_http_variable_value_t     *vv;
    ngx_http_coleice_loc_conf_t   *lcf;
    ngx_http_coleice_main_conf_t  *mcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_coleice_module);
    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);

    if (!lcf->enable || mcf->keys == NULL || r != r->main) {
        return NGX_DECLINED;
    }

    if (lcf->bypass) {
        switch (ngx_http_test_predicates(r, lcf->bypass)) {

        case NGX_ERROR:
            r->error_page = 1;
            return NGX_HTTP_INTERNAL_SERVER_ERROR;

        case NGX_DECLINED:
            ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_BYPASS);
            return NGX_DECLINED;

        default: /* NGX_OK */
            break;
        }
    }

    if (ngx_http_coleice_difficulty(r, lcf, &difficulty) != NGX_OK) {
        r->error_page = 1;
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_coleice_client(r, lcf, &client);

    now = (uint64_t) ngx_time();
    spent = 0;

    vv = ngx_http_get_indexed_variable(r, mcf->http_cookie_index);

    if (vv != NULL && !vv->not_found && vv->len) {
        p = vv->data;

        while (ngx_http_coleice_next_cookie(&p, vv->data + vv->len,
                                            &lcf->cookie_name, &cookie))
        {
            if (!coleice_clearance_check(mcf->keys, &client, cookie, now,
                                         &info)
                || !ngx_http_coleice_clearance_fits(lcf, &info, now,
                                                    difficulty))
            {
                continue;
            }

            /*
             * A spent clearance is refused everywhere. Only metered
             * locations register clearances in the ledger; elsewhere a
             * clearance is only looked up.
             */

            /*
             * The entry must outlive every clearance with this id: the same
             * solution may be posted again to any server of the http block,
             * under its own coleice_ttl.
             */

            expires = 0;

            if (lcf->budget || lcf->beacon) {
                expires = (time_t) ngx_max(info.expires_at,
                                           info.issued_at
                                           + (uint64_t) mcf->max_ttl);
            }

            if (mcf->zone != NULL
                && ngx_http_coleice_ledger_spent(mcf, info.id, expires))
            {
                spent = 1;
                continue;
            }

            ctx = ngx_http_coleice_get_ctx(r);
            if (ctx == NULL) {
                r->error_page = 1;
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            if (!ctx->cleared) {
                ctx->budget = lcf->budget;
                ctx->beacon = lcf->beacon;
                ctx->beacon_slack = lcf->beacon_slack;
                ctx->path = lcf->path;

            } else {
                /*
                 * Admitted again after an internal redirect: the page is
                 * metered under the stricter policy of both locations.
                 */

                if (lcf->budget
                    && (ctx->budget == 0 || lcf->budget < ctx->budget))
                {
                    ctx->budget = lcf->budget;
                }

                if (lcf->beacon
                    && (!ctx->beacon || lcf->beacon_slack < ctx->beacon_slack))
                {
                    ctx->beacon = 1;
                    ctx->beacon_slack = lcf->beacon_slack;
                    ctx->path = lcf->path;
                }
            }

            ctx->result = NGX_HTTP_COLEICE_PASS;
            ctx->probe = (info.flags & COLEICE_FLAG_PROBES_OK) ? 1 : 2;
            ctx->cleared = 1;
            ngx_memcpy(ctx->id, info.id, COLEICE_CLEARANCE_ID_LEN);

            return NGX_DECLINED;
        }
    }

    /* Not admitted here: whatever an earlier location decided no longer
     * describes this response. */

    ctx = ngx_http_coleice_find_ctx(r);
    if (ctx != NULL) {
        ctx->cleared = 0;
    }

    /*
     * Refused or challenged here. Whatever status finalizes the request
     * (the 403, the challenge, or a 400 from discarding a malformed body),
     * no error_page may hand it to another location.
     */
    r->error_page = 1;

    /* Spent: a fresh challenge, as if there were no cookie. */

    if (spent && (r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return ngx_http_coleice_challenge(r, mcf, lcf, difficulty,
                                          NGX_HTTP_COLEICE_EXHAUSTED);
    }

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return ngx_http_coleice_deny(r);
    }

    return ngx_http_coleice_challenge(r, mcf, lcf, difficulty,
                                      NGX_HTTP_COLEICE_CHALLENGE);
}


/*
 * Refuse a request that cannot be challenged (not GET or HEAD). The 403 is
 * sent here, like the challenge page, not handed back to nginx: an
 * error_page could otherwise pass the request on, method and body
 * included, to wherever it points.
 */
static ngx_int_t
ngx_http_coleice_deny(ngx_http_request_t *r)
{
    ngx_int_t  rc;

    static const coleice_slice_t  text = {
        (const uint8_t *) "text/plain; charset=utf-8",
        sizeof("text/plain; charset=utf-8") - 1
    };

    ngx_http_coleice_set_result(r, NGX_HTTP_COLEICE_DENY);

    if (ngx_http_coleice_add_static(r, "Coleice-Mitigated", "challenge")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "Cache-Control", "no-store")
           != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ngx_http_coleice_send(r, NGX_HTTP_FORBIDDEN, text,
                               (u_char *) "Forbidden\n",
                               sizeof("Forbidden\n") - 1);

    ngx_http_finalize_request(r, rc);

    return NGX_DONE;
}


/*
 * Send the challenge page and finalize the request. Nothing may touch `r`
 * afterwards: finalizing can free it.
 */
static ngx_int_t
ngx_http_coleice_challenge(ngx_http_request_t *r,
    ngx_http_coleice_main_conf_t *mcf, ngx_http_coleice_loc_conf_t *lcf,
    ngx_uint_t difficulty, ngx_uint_t result)
{
    int                         rc;
    coleice_buf_t               html;
    coleice_page_t              page;
    coleice_slice_t             csp;
    coleice_client_t            client;
    ngx_http_variable_value_t  *vv;

    static const coleice_slice_t  html_type = {
        (const uint8_t *) "text/html; charset=utf-8",
        sizeof("text/html; charset=utf-8") - 1
    };

    ngx_memzero(&page, sizeof(coleice_page_t));

    page.now = (uint64_t) ngx_time();
    page.difficulty = (uint8_t) difficulty;
    page.cost = (uint8_t) lcf->cost;

    if (RAND_bytes(page.random, COLEICE_NONCE_LEN) != 1) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "coleice: RAND_bytes() failed");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    page.return_uri = ngx_http_coleice_slice(&r->unparsed_uri);
    page.tpl = ngx_http_coleice_slice(&lcf->tpl);
    page.prefix = ngx_http_coleice_slice(&lcf->path);
    page.host = ngx_http_coleice_slice(&r->headers_in.server);

    vv = ngx_http_get_indexed_variable(r, mcf->request_id_index);
    if (vv != NULL && !vv->not_found) {
        page.request_id.data = vv->data;
        page.request_id.len = vv->len;
    }

    ngx_http_coleice_client(r, lcf, &client);

    rc = coleice_challenge_page(mcf->keys, &client, &page,
                                ngx_http_coleice_alloc, r->pool, &html);
    if (rc != COLEICE_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "coleice: could not render the challenge page (%d)", rc);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    csp = coleice_page_csp();

    if (ngx_http_coleice_add_static(r, "Cache-Control", "no-store")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "Coleice-Mitigated", "challenge")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "X-Content-Type-Options", "nosniff")
           != NGX_OK
        || ngx_http_coleice_add_static(r, "Referrer-Policy", "same-origin")
           != NGX_OK
        || ngx_http_coleice_add_header(r, "Content-Security-Policy",
                                       (u_char *) csp.data, csp.len)
           != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_coleice_set_result(r, result);

    rc = ngx_http_coleice_send(r, (ngx_uint_t) lcf->status, html_type,
                               html.data, html.len);

    ngx_http_finalize_request(r, rc);

    return NGX_DONE;
}


/* Metering: count pages per clearance and add the render beacon. */

static ngx_uint_t
ngx_http_coleice_type_is(ngx_str_t *type, char *prefix, size_t len)
{
    return type->len >= len
           && ngx_strncasecmp(type->data, (u_char *) prefix, len) == 0
           && (type->len == len || type->data[len] == ';'
               || type->data[len] == ' ' || type->data[len] == '\t');
}


/* Only pages count: what the server sends decides, not what the client
 * claims to want, and a Range request does not change what a page is. */
static ngx_uint_t
ngx_http_coleice_is_page(ngx_http_request_t *r)
{
    ngx_str_t  *type;

    type = &r->headers_out.content_type;

    if (ngx_http_coleice_type_is(type, "text/html", sizeof("text/html") - 1)
        || ngx_http_coleice_type_is(type, "application/xhtml+xml",
                                    sizeof("application/xhtml+xml") - 1))
    {
        return 1;
    }

    /* The answer to a multi-range request can still be a whole page. */

    return r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT
           && ngx_http_coleice_type_is(type, "multipart/byteranges",
                                       sizeof("multipart/byteranges") - 1);
}


static ngx_int_t
ngx_http_coleice_header_filter(ngx_http_request_t *r)
{
    u_char                        *p;
    size_t                         len;
    ngx_uint_t                     over;
    ngx_http_coleice_ctx_t        *ctx;
    ngx_http_coleice_entry_t      *e;
    ngx_http_coleice_ledger_t     *lg;
    ngx_http_coleice_main_conf_t  *mcf;

    if (r != r->main
        || (r->headers_out.status != NGX_HTTP_OK
            && r->headers_out.status != NGX_HTTP_PARTIAL_CONTENT))
    {
        return ngx_http_next_header_filter(r);
    }

    /* The policy is the one of the location that admitted the request,
     * which an internal redirect may have left. */

    ctx = ngx_http_coleice_find_ctx(r);

    if (ctx == NULL || !ctx->cleared || (ctx->budget == 0 && !ctx->beacon)) {
        return ngx_http_next_header_filter(r);
    }

    if (!ngx_http_coleice_is_page(r)) {
        return ngx_http_next_header_filter(r);
    }

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);
    lg = mcf->zone->data;
    over = 0;

    ngx_shmtx_lock(&lg->shpool->mutex);

    e = ngx_http_coleice_ledger_get(lg, ctx->id, 0);

    if (e != NULL) {
        if (e->spent) {
            /*
             * Admitted alongside the page that used the clearance up:
             * requests sent in parallel all pass the gate before the first
             * of them is counted here.
             */
            over = 1;

        } else {
            e->documents++;

            if ((ctx->budget && e->documents >= ctx->budget)
                || (ctx->beacon
                    && e->documents > e->beacons + ctx->beacon_slack))
            {
                e->spent = 1;
            }
        }
    }

    ngx_shmtx_unlock(&lg->shpool->mutex);

    if (over) {
        ctx->result = NGX_HTTP_COLEICE_EXHAUSTED;
        ctx->cleared = 0;

        /* Refused, not handed to an error_page location to serve. */
        r->error_page = 1;

        return ngx_http_filter_finalize_request(r, &ngx_http_coleice_module,
                                                NGX_HTTP_FORBIDDEN);
    }

    if (ctx->beacon) {
        len = sizeof("<b/00000000.css>; rel=preload; as=style") - 1
              + ctx->path.len;

        p = ngx_pnalloc(r->pool, len);
        if (p == NULL) {
            return NGX_ERROR;
        }

        /* A fresh URL per page, so it is never served from cache. */

        ngx_sprintf(p, "<%Vb/%08xD.css>; rel=preload; as=style", &ctx->path,
                    (uint32_t) ngx_random());

        if (ngx_http_coleice_add_header(r, "Link", p, len) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return ngx_http_next_header_filter(r);
}


/* Variables */

static ngx_int_t
ngx_http_coleice_result_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_coleice_find_ctx(r);

    if (ctx == NULL || ctx->result == NGX_HTTP_COLEICE_NONE) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = ngx_http_coleice_results[ctx->result].len;
    v->data = ngx_http_coleice_results[ctx->result].data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_coleice_id_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                  *p;
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_coleice_find_ctx(r);

    if (ctx == NULL || !ctx->cleared) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, 2 * COLEICE_CLEARANCE_ID_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_hex_dump(p, ctx->id, COLEICE_CLEARANCE_ID_LEN) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_coleice_probe_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_coleice_ctx_t  *ctx;

    ctx = ngx_http_coleice_find_ctx(r);

    if (ctx == NULL || ctx->probe == 0 || ctx->probe > 2) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = ngx_http_coleice_probe_values[ctx->probe].len;
    v->data = ngx_http_coleice_probe_values[ctx->probe].data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_coleice_tls_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    int                            verdict;
    coleice_slice_t                ua, ciphers, protocol;
    ngx_http_variable_value_t     *vv;
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);

    ngx_memzero(&ua, sizeof(coleice_slice_t));
    ngx_memzero(&ciphers, sizeof(coleice_slice_t));
    ngx_memzero(&protocol, sizeof(coleice_slice_t));

    if (r->headers_in.user_agent) {
        ua = ngx_http_coleice_slice(&r->headers_in.user_agent->value);
    }

    if (mcf->ssl_ciphers_index != NGX_ERROR && r->connection->ssl) {
        vv = ngx_http_get_indexed_variable(r, mcf->ssl_ciphers_index);
        if (vv != NULL && !vv->not_found) {
            ciphers.data = vv->data;
            ciphers.len = vv->len;
        }

        vv = ngx_http_get_indexed_variable(r, mcf->ssl_protocol_index);
        if (vv != NULL && !vv->not_found) {
            protocol.data = vv->data;
            protocol.len = vv->len;
        }
    }

    verdict = coleice_tls_assess(ua, ciphers, protocol);

    if (verdict < COLEICE_TLS_NONE || verdict > COLEICE_TLS_MISMATCH) {
        verdict = COLEICE_TLS_NONE;
    }

    v->len = ngx_http_coleice_tls_values[verdict].len;
    v->data = ngx_http_coleice_tls_values[verdict].data;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * Reputation. Each worker keeps its own copy of the database file in memory
 * and checks every `refresh` seconds, on a timer, whether it has been
 * replaced, so idle workers stay current too. A copy, not a mapping:
 * rewriting the file in place can then never crash a worker.
 */

static u_char           *ngx_http_coleice_rep_data;
static size_t            ngx_http_coleice_rep_len;
static time_t            ngx_http_coleice_rep_checked;
static time_t            ngx_http_coleice_rep_mtime;
static time_t            ngx_http_coleice_rep_generated;
static time_t            ngx_http_coleice_rep_warned;
static ngx_file_uniq_t   ngx_http_coleice_rep_uniq;
static ngx_event_t       ngx_http_coleice_rep_event;


static void
ngx_http_coleice_rep_refresh(ngx_http_coleice_main_conf_t *mcf,
    ngx_log_t *log)
{
    u_char           *p;
    size_t            size;
    ssize_t           n;
    uint64_t          generated;
    ngx_fd_t          fd;
    ngx_file_info_t   fi;
    coleice_slice_t   s;

    if (mcf->rep_path.len == 0
        || (ngx_http_coleice_rep_checked
            && ngx_time() - ngx_http_coleice_rep_checked < mcf->rep_refresh))
    {
        return;
    }

    ngx_http_coleice_rep_checked = ngx_time();

    if (ngx_file_info(mcf->rep_path.data, &fi) == NGX_FILE_ERROR) {
        if (ngx_http_coleice_rep_data == NULL) {
            ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                          "coleice: reputation database \"%V\" unavailable",
                          &mcf->rep_path);
        }
        return;
    }

    if (ngx_http_coleice_rep_data != NULL
        && ngx_file_uniq(&fi) == ngx_http_coleice_rep_uniq
        && ngx_file_mtime(&fi) == ngx_http_coleice_rep_mtime
        && (size_t) ngx_file_size(&fi) == ngx_http_coleice_rep_len)
    {
        return;
    }

    /*
     * The file was only looked at by name so far, and the directory belongs
     * to the updater's user: by now the name may stand for something else.
     * Open it without blocking (a FIFO would otherwise stall the worker)
     * and check what was actually opened.
     */

    fd = ngx_open_file(mcf->rep_path.data, NGX_FILE_RDONLY|NGX_FILE_NONBLOCK,
                       NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      ngx_open_file_n " \"%V\" failed", &mcf->rep_path);
        return;
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      ngx_fd_info_n " \"%V\" failed", &mcf->rep_path);
        ngx_close_file(fd);
        return;
    }

    if (!ngx_is_file(&fi)
        || ngx_file_size(&fi) <= 0
        || ngx_file_size(&fi) > NGX_HTTP_COLEICE_REP_MAX)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "coleice: reputation database \"%V\" is not a regular "
                      "file of a sensible size", &mcf->rep_path);
        ngx_close_file(fd);
        return;
    }

    size = (size_t) ngx_file_size(&fi);

    p = ngx_alloc(size, log);

    n = (p == NULL) ? -1 : ngx_read_fd(fd, p, size);

    ngx_close_file(fd);

    s.data = p;
    s.len = size;

    if (n != (ssize_t) size || !coleice_reputation_valid(s)) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "coleice: \"%V\" is not a valid reputation database, "
                      "keeping the previous one", &mcf->rep_path);
        if (p) {
            ngx_free(p);
        }
        return;
    }

    if (ngx_http_coleice_rep_data) {
        ngx_free(ngx_http_coleice_rep_data);
    }

    ngx_http_coleice_rep_data = p;
    ngx_http_coleice_rep_len = size;
    ngx_http_coleice_rep_uniq = ngx_file_uniq(&fi);
    ngx_http_coleice_rep_mtime = ngx_file_mtime(&fi);
    /* The age of its oldest feed data; never in the future. */
    generated = coleice_reputation_generated_at(s);
    ngx_http_coleice_rep_generated =
        (generated > (uint64_t) ngx_time()) ? ngx_time() : (time_t) generated;
    ngx_http_coleice_rep_warned = 0;

    ngx_log_error(NGX_LOG_INFO, log, 0,
                  "coleice: loaded reputation database \"%V\" (%uz bytes)",
                  &mcf->rep_path, size);
}


/*
 * A database nobody updates any more keeps marking addresses as crawlers
 * long after they have been handed to someone else. Say so, once a day.
 */
static void
ngx_http_coleice_rep_check_age(ngx_http_coleice_main_conf_t *mcf,
    ngx_log_t *log)
{
    time_t  now;

    now = ngx_time();

    if (ngx_http_coleice_rep_data == NULL
        || ngx_http_coleice_rep_generated == 0
        || now - ngx_http_coleice_rep_generated < NGX_HTTP_COLEICE_REP_STALE
        || (ngx_http_coleice_rep_warned
            && now - ngx_http_coleice_rep_warned < 86400))
    {
        return;
    }

    ngx_http_coleice_rep_warned = now;

    ngx_log_error(NGX_LOG_WARN, log, 0,
                  "coleice: reputation database \"%V\" holds feed data "
                  "from %T days ago; check coleice-reputation-update",
                  &mcf->rep_path,
                  (now - ngx_http_coleice_rep_generated) / 86400);
}


static void
ngx_http_coleice_rep_timer(ngx_event_t *ev)
{
    ngx_http_coleice_main_conf_t  *mcf = ev->data;

    if (ngx_exiting || ngx_quit || ngx_terminate) {
        return;
    }

    ngx_http_coleice_rep_checked = 0;
    ngx_http_coleice_rep_refresh(mcf, ev->log);
    ngx_http_coleice_rep_check_age(mcf, ev->log);

    ngx_add_timer(ev, (ngx_msec_t) mcf->rep_refresh * 1000);
}


static ngx_int_t
ngx_http_coleice_init_process(ngx_cycle_t *cycle)
{
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_coleice_module);

    if (mcf == NULL || mcf->rep_path.len == 0) {
        return NGX_OK;
    }

    /* Only processes that serve requests need the database (not the cache
     * manager or loader). */

    if (ngx_process != NGX_PROCESS_WORKER && ngx_process != NGX_PROCESS_SINGLE) {
        return NGX_OK;
    }

    ngx_http_coleice_rep_checked = 0;
    ngx_http_coleice_rep_refresh(mcf, cycle->log);

    ngx_memzero(&ngx_http_coleice_rep_event, sizeof(ngx_event_t));
    ngx_http_coleice_rep_event.handler = ngx_http_coleice_rep_timer;
    ngx_http_coleice_rep_event.data = mcf;
    ngx_http_coleice_rep_event.log = cycle->log;
    ngx_http_coleice_rep_event.cancelable = 1;

    ngx_add_timer(&ngx_http_coleice_rep_event,
                  (ngx_msec_t) mcf->rep_refresh * 1000);

    return NGX_OK;
}


/* $coleice_asn (data 0), $coleice_rep (1), $coleice_score (2) */
static ngx_int_t
ngx_http_coleice_rep_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                        *p;
    uint32_t                       bit;
    struct sockaddr               *sa;
    coleice_rep_t                  rep;
    coleice_slice_t                db, addr, name;
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_http_get_module_main_conf(r, ngx_http_coleice_module);

    ngx_http_coleice_rep_refresh(mcf, r->connection->log);

    db.data = ngx_http_coleice_rep_data;
    db.len = ngx_http_coleice_rep_len;

    ngx_memzero(&addr, sizeof(coleice_slice_t));
    sa = r->connection->sockaddr;

    if (sa->sa_family == AF_INET) {
        addr.data = (uint8_t *) &((struct sockaddr_in *) sa)->sin_addr;
        addr.len = 4;
#if (NGX_HAVE_INET6)
    } else if (sa->sa_family == AF_INET6) {
        addr.data = ((struct sockaddr_in6 *) sa)->sin6_addr.s6_addr;
        addr.len = 16;
#endif
    }

    if (db.data == NULL || !coleice_reputation_lookup(db, addr, &rep)) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, 256);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->data = p;

    switch (data) {

    case 0:
        v->len = rep.asn ? ngx_sprintf(p, "%uD", rep.asn) - p : 0;
        break;

    case 1:
        for (bit = 0; bit < COLEICE_REP_MAX_FLAGS; bit++) {
            if (!(rep.flags & ((uint32_t) 1 << bit))) {
                continue;
            }

            name = coleice_reputation_flag_name(bit);
            if (name.len == 0 || p + name.len + 1 > v->data + 256) {
                continue;
            }

            if (p != v->data) {
                *p++ = ',';
            }

            p = ngx_cpymem(p, name.data, name.len);
        }

        v->len = p - v->data;
        break;

    default:
        v->len = ngx_sprintf(p, "%uD", coleice_reputation_score(rep.flags)) - p;
        break;
    }

    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}


/* Configuration */

static ngx_int_t
ngx_http_coleice_read_file(ngx_conf_t *cf, ngx_str_t *name, size_t max,
    ngx_str_t *out)
{
    size_t           size;
    ssize_t          n;
    ngx_fd_t         fd;
    ngx_int_t        rc;
    ngx_file_info_t  fi;

    out->data = NULL;
    out->len = 0;
    size = 0;

    if (ngx_conf_full_name(cf->cycle, name, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    fd = ngx_open_file(name->data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_open_file_n " \"%s\" failed", name->data);
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_fd_info_n " \"%s\" failed", name->data);
        goto done;
    }

    if (!ngx_is_file(&fi)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" is not a regular file", name->data);
        goto done;
    }

    size = (size_t) ngx_file_size(&fi);

    if (size > max) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" is larger than %uz bytes", name->data, max);
        goto done;
    }

    out->data = ngx_pnalloc(cf->pool, size ? size : 1);
    if (out->data == NULL) {
        goto done;
    }

    n = ngx_read_fd(fd, out->data, size);

    if (n == -1) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_read_fd_n " \"%s\" failed", name->data);
        goto done;
    }

    if ((size_t) n != size) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           ngx_read_fd_n " \"%s\" returned only %z bytes",
                           name->data, n);
        goto done;
    }

    out->len = size;
    rc = NGX_OK;

done:

    if (rc != NGX_OK && out->data != NULL) {
        /* It may be a secret: leave none of it behind. */
        ngx_explicit_memzero(out->data, size ? size : 1);
        out->data = NULL;
    }

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_ALERT, cf, ngx_errno,
                           ngx_close_file_n " \"%s\" failed", name->data);
    }

    return rc;
}


static void
ngx_http_coleice_free_keys(void *data)
{
    coleice_keys_free(data);
}


static char *
ngx_http_coleice_secret_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_main_conf_t *mcf = conf;

    int                  rc;
    ngx_str_t           *value, secret;
    ngx_file_info_t      fi;
    ngx_pool_cleanup_t  *cln;

    value = cf->args->elts;

    if (mcf->keys == NULL) {
        mcf->keys = coleice_keys_new();
        if (mcf->keys == NULL) {
            return NGX_CONF_ERROR;
        }

        cln = ngx_pool_cleanup_add(cf->pool, 0);
        if (cln == NULL) {
            coleice_keys_free(mcf->keys);
            mcf->keys = NULL;
            return NGX_CONF_ERROR;
        }

        cln->handler = ngx_http_coleice_free_keys;
        cln->data = mcf->keys;
    }

    if (ngx_http_coleice_read_file(cf, &value[1], COLEICE_MAX_SECRET_LEN,
                                   &secret)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    rc = coleice_keys_add(mcf->keys, ngx_http_coleice_slice(&secret));

    ngx_explicit_memzero(secret.data, secret.len);

    /* Anyone who can read the secret can issue clearances. (value[1] now
     * holds the full path.) */

    if (ngx_file_info(value[1].data, &fi) != NGX_FILE_ERROR) {
        if (ngx_file_access(&fi) & 0077) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "secret file \"%V\" can be read by other "
                               "users; make it readable by its owner only",
                               &value[1]);
        }

        if (fi.st_uid != 0 && fi.st_uid != geteuid()) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "secret file \"%V\" belongs to another user, "
                               "who can read and replace it; make root its "
                               "owner", &value[1]);
        }
    }

    switch (rc) {

    case COLEICE_OK:
        return NGX_CONF_OK;

    case 1:
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "secret in \"%V\" is shorter than 32 bytes",
                           &value[1]);
        return NGX_CONF_ERROR;

    default:
        return NGX_CONF_ERROR;
    }
}


static char *
ngx_http_coleice_template(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    ngx_str_t        *value;
    coleice_slice_t   reason;

    if (lcf->tpl.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_http_coleice_read_file(cf, &value[1], 1024 * 1024, &lcf->tpl)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (coleice_template_check(ngx_http_coleice_slice(&lcf->tpl), &reason)
        != COLEICE_OK)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"%V\": %*s",
                           &value[1], reason.len, reason.data);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_coleice_cookie_name(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    u_char      c;
    ngx_str_t  *value;
    ngx_uint_t  i;

    if (lcf->cookie_name.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (value[1].len == 0 || value[1].len > 64) {
        return "must be 1 to 64 characters";
    }

    for (i = 0; i < value[1].len; i++) {
        c = value[1].data[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '_' || c == '-'))
        {
            return "may only contain letters, digits, \"_\" and \"-\"";
        }
    }

    lcf->cookie_name = value[1];

    return NGX_CONF_OK;
}


static char *
ngx_http_coleice_bind_prefix(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    ngx_int_t   v4, v6;
    ngx_str_t  *value;

    if (lcf->v4_prefix != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;

    v4 = ngx_atoi(value[1].data, value[1].len);
    v6 = ngx_atoi(value[2].data, value[2].len);

    if (v4 == NGX_ERROR || v4 > 32) {
        return "has an invalid IPv4 prefix length (0-32)";
    }

    if (v6 == NGX_ERROR || v6 > 128) {
        return "has an invalid IPv6 prefix length (0-128)";
    }

    lcf->v4_prefix = v4;
    lcf->v6_prefix = v6;

    return NGX_CONF_OK;
}


static char *
ngx_http_coleice_path(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    u_char      c;
    ngx_str_t  *value;
    ngx_uint_t  i;

    if (lcf->path.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (value[1].len < 2 || value[1].len > 128
        || value[1].data[0] != '/' || value[1].data[value[1].len - 1] != '/')
    {
        return "must start and end with \"/\"";
    }

    for (i = 0; i < value[1].len; i++) {
        c = value[1].data[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '/'
              || c == '.'))
        {
            return "may only contain letters, digits, \"_\", \"-\", \".\" "
                   "and \"/\"";
        }
    }

    lcf->path = value[1];

    return NGX_CONF_OK;
}


/* coleice_reputation path [refresh=time] */
static char *
ngx_http_coleice_reputation(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_main_conf_t *mcf = conf;

    ngx_str_t  *value, s;

    if (mcf->rep_path.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    mcf->rep_path = value[1];

    if (ngx_conf_full_name(cf->cycle, &mcf->rep_path, 0) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    mcf->rep_refresh = 60;

    if (cf->args->nelts == 3) {
        if (ngx_strncmp(value[2].data, "refresh=", 8) != 0) {
            return "takes \"refresh=time\" as its second parameter";
        }

        s.data = value[2].data + 8;
        s.len = value[2].len - 8;

        mcf->rep_refresh = ngx_parse_time(&s, 1);
        if (mcf->rep_refresh == (time_t) NGX_ERROR || mcf->rep_refresh < 1) {
            return "has an invalid refresh time";
        }
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_coleice_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_main_conf_t *mcf = conf;

    u_char                     *colon;
    ssize_t                     size;
    ngx_str_t                  *value, name, s;
    ngx_http_coleice_ledger_t  *ledger;

    if (mcf->zone != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    colon = ngx_strlchr(value[1].data, value[1].data + value[1].len, ':');
    if (colon == NULL || colon == value[1].data) {
        return "takes \"name:size\"";
    }

    name.data = value[1].data;
    name.len = colon - value[1].data;

    s.data = colon + 1;
    s.len = value[1].data + value[1].len - s.data;

    size = ngx_parse_size(&s);
    if (size == NGX_ERROR || size < (ssize_t) (8 * ngx_pagesize)) {
        return "has an invalid or too small size";
    }

    ledger = ngx_pcalloc(cf->pool, sizeof(ngx_http_coleice_ledger_t));
    if (ledger == NULL) {
        return NGX_CONF_ERROR;
    }

    mcf->zone = ngx_shared_memory_add(cf, &name, size,
                                      &ngx_http_coleice_module);
    if (mcf->zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (mcf->zone->data) {
        return "uses a zone name that is already in use";
    }

    mcf->zone->init = ngx_http_coleice_init_zone;
    mcf->zone->data = ledger;

    return NGX_CONF_OK;
}


/* coleice_memory size | off: memory per attempt, rounded down to a power of
 * two, as log2 of scrypt's N (blocks of 128 bytes). */
static char *
ngx_http_coleice_memory(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    ssize_t     size;
    ngx_int_t   cost;
    ngx_str_t  *value;

    if (lcf->cost != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->cost = 0;
        return NGX_CONF_OK;
    }

    size = ngx_parse_size(&value[1]);
    if (size == NGX_ERROR) {
        return "has an invalid size";
    }

    for (cost = 0; ((ssize_t) 128 << (cost + 1)) <= size && cost < 62; cost++) {
        /* void */
    }

    if (cost < COLEICE_MIN_COST || cost > COLEICE_MAX_COST) {
        return "must be between 128k and 4m, or \"off\"";
    }

    lcf->cost = cost;

    return NGX_CONF_OK;
}


static char *
ngx_http_coleice_probes(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    ngx_str_t  *value;

    if (lcf->enforce_probes != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "enforce") == 0) {
        lcf->enforce_probes = 1;

    } else if (ngx_strcmp(value[1].data, "monitor") == 0) {
        lcf->enforce_probes = 0;

    } else {
        return "must be \"monitor\" or \"enforce\"";
    }

    return NGX_CONF_OK;
}


/* coleice_verify_limit number | off */
static char *
ngx_http_coleice_verify_limit(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_coleice_loc_conf_t *lcf = conf;

    ngx_int_t   n;
    ngx_str_t  *value;

    if (lcf->verify_limit != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->verify_limit = 0;
        return NGX_CONF_OK;
    }

    n = ngx_atoi(value[1].data, value[1].len);
    if (n == NGX_ERROR || n == 0) {
        return "must be a positive number or \"off\"";
    }

    lcf->verify_limit = (ngx_uint_t) n;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_coleice_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_coleice_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static void *
ngx_http_coleice_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_coleice_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     mcf->keys = NULL;
     */

    mcf->request_id_index = NGX_ERROR;
    mcf->http_cookie_index = NGX_ERROR;
    mcf->ssl_ciphers_index = NGX_ERROR;
    mcf->ssl_protocol_index = NGX_ERROR;

    return mcf;
}


/*
 * Without coleice_zone, a small zone of its own: the verify limit (which
 * bounds the memory-hard work an address can cause) must not depend on the
 * operator remembering one.
 */
static char *
ngx_http_coleice_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_coleice_main_conf_t *mcf = conf;

    ngx_str_t                   name = ngx_string("coleice");
    ngx_http_coleice_ledger_t  *ledger;

    if (mcf->keys == NULL || mcf->zone != NULL) {
        return NGX_CONF_OK;
    }

    ledger = ngx_pcalloc(cf->pool, sizeof(ngx_http_coleice_ledger_t));
    if (ledger == NULL) {
        return NGX_CONF_ERROR;
    }

    mcf->zone = ngx_shared_memory_add(cf, &name, NGX_HTTP_COLEICE_DEFAULT_ZONE,
                                      &ngx_http_coleice_module);
    if (mcf->zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (mcf->zone->data) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "the default coleice zone name \"coleice\" is "
                           "already in use; set \"coleice_zone\"");
        return NGX_CONF_ERROR;
    }

    mcf->zone->init = ngx_http_coleice_init_zone;
    mcf->zone->data = ledger;
    mcf->zone_default = 1;

    return NGX_CONF_OK;
}


static void *
ngx_http_coleice_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_coleice_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_coleice_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     conf->tpl = { 0, NULL };
     *     conf->cookie_name = { 0, NULL };
     *     conf->path = { 0, NULL };
     *     conf->gated = 0;
     */

    conf->enable = NGX_CONF_UNSET;
    conf->difficulty = NGX_CONF_UNSET_PTR;
    conf->cost = NGX_CONF_UNSET;
    conf->bypass = NGX_CONF_UNSET_PTR;
    conf->status = NGX_CONF_UNSET;
    conf->ttl = NGX_CONF_UNSET;
    conf->cookie_secure = NGX_CONF_UNSET_UINT;
    conf->verify_limit = NGX_CONF_UNSET_UINT;
    conf->verify_origin = NGX_CONF_UNSET;
    conf->v4_prefix = NGX_CONF_UNSET;
    conf->v6_prefix = NGX_CONF_UNSET;
    conf->enforce_probes = NGX_CONF_UNSET;
    conf->budget = NGX_CONF_UNSET_UINT;
    conf->beacon = NGX_CONF_UNSET;
    conf->beacon_slack = NGX_CONF_UNSET_UINT;

    return conf;
}


static char *
ngx_http_coleice_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_coleice_loc_conf_t *prev = parent;
    ngx_http_coleice_loc_conf_t *conf = child;

    ngx_http_coleice_loc_conf_t   *slcf;
    ngx_http_core_srv_conf_t      *cscf;
    ngx_http_coleice_main_conf_t  *mcf;

    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_ptr_value(conf->difficulty, prev->difficulty, NULL);
    ngx_conf_merge_value(conf->cost, prev->cost, COLEICE_DEFAULT_COST);
    ngx_conf_merge_ptr_value(conf->bypass, prev->bypass, NULL);
    ngx_conf_merge_value(conf->status, prev->status, NGX_HTTP_FORBIDDEN);
    ngx_conf_merge_str_value(conf->tpl, prev->tpl, "");
    ngx_conf_merge_sec_value(conf->ttl, prev->ttl, 3600);

    if (conf->ttl < 1 || conf->ttl > NGX_HTTP_COLEICE_MAX_TTL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"coleice_ttl\" must be between 1s and 365d");
        return NGX_CONF_ERROR;
    }

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_coleice_module);

    /*
     * Clearances are issued with the coleice_ttl of a server that protects
     * something, which is also that of its protected locations (the
     * directive is not allowed in a location).
     */
    if (conf->enable && conf->ttl > mcf->max_ttl) {
        mcf->max_ttl = conf->ttl;
    }
    ngx_conf_merge_str_value(conf->cookie_name, prev->cookie_name,
                             NGX_HTTP_COLEICE_DEFAULT_COOKIE);
    ngx_conf_merge_value(conf->v4_prefix, prev->v4_prefix, 24);
    ngx_conf_merge_value(conf->v6_prefix, prev->v6_prefix, 64);
    ngx_conf_merge_str_value(conf->path, prev->path,
                             NGX_HTTP_COLEICE_DEFAULT_PATH);
    ngx_conf_merge_value(conf->enforce_probes, prev->enforce_probes, 0);
    ngx_conf_merge_uint_value(conf->budget, prev->budget, 0);
    ngx_conf_merge_value(conf->beacon, prev->beacon, 0);
    ngx_conf_merge_uint_value(conf->beacon_slack, prev->beacon_slack, 4);
    ngx_conf_merge_uint_value(conf->cookie_secure, prev->cookie_secure,
                              NGX_HTTP_COLEICE_SECURE_AUTO);
    ngx_conf_merge_value(conf->verify_origin, prev->verify_origin, 1);
    ngx_conf_merge_uint_value(conf->verify_limit, prev->verify_limit,
                              NGX_HTTP_COLEICE_VERIFY_LIMIT);

    if (conf->ttl <= 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"coleice_ttl\" must be positive");
        return NGX_CONF_ERROR;
    }

    if (conf->difficulty != NULL && conf->difficulty->lengths == NULL) {
        if (ngx_atoi(conf->difficulty->value.data, conf->difficulty->value.len)
            == NGX_ERROR)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid \"coleice_difficulty\" value \"%V\"",
                               &conf->difficulty->value);
            return NGX_CONF_ERROR;
        }
    }

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_coleice_module);

    if (conf->enable && mcf->keys == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"coleice\" requires \"coleice_secret_file\" "
                           "in the http block");
        return NGX_CONF_ERROR;
    }

    if ((conf->budget || conf->beacon) && mcf->zone == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"coleice_budget\" and \"coleice_beacon\" "
                           "require \"coleice_zone\" in the http block");
        return NGX_CONF_ERROR;
    }

    if ((conf->budget || conf->beacon) && conf->enable && mcf->zone_default
        && !mcf->metering_warned)
    {
        /* Metering fills a small zone, and then the verify limit fails open. */
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "metering uses the default 1 MiB ledger zone; "
                           "size it for your traffic with \"coleice_zone\"");
        mcf->metering_warned = 1;
    }

    /* Browsers match these prefixes case-insensitively. */
    if ((ngx_strncasecmp(conf->cookie_name.data, (u_char *) "__Host-", 7) == 0
         || ngx_strncasecmp(conf->cookie_name.data, (u_char *) "__Secure-", 9)
            == 0)
        && conf->cookie_secure != NGX_HTTP_COLEICE_SECURE_ON)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "cookie name \"%V\" requires "
                           "\"coleice_cookie_secure on\"", &conf->cookie_name);
        return NGX_CONF_ERROR;
    }

    /*
     * Let the server this configuration belongs to serve the endpoints.
     * (While merging, the context holds that server's configurations.)
     */

    if (conf->enable) {
        cscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_core_module);
        slcf = cscf->ctx->loc_conf[ngx_http_coleice_module.ctx_index];
        slcf->gated = 1;
    }

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_coleice_init(ngx_conf_t *cf)
{
    ngx_str_t                      name = ngx_string("request_id");
    ngx_str_t                      cookie = ngx_string("http_cookie");
#if (NGX_HTTP_SSL)
    ngx_str_t                      ciphers = ngx_string("ssl_ciphers");
    ngx_str_t                      protocol = ngx_string("ssl_protocol");
#endif
    ngx_http_handler_pt           *h;
    ngx_http_core_main_conf_t     *cmcf;
    ngx_http_coleice_main_conf_t  *mcf;

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_coleice_module);

    if (mcf->keys == NULL) {
        /* Loaded but not configured: stay out of the request path. */
        return NGX_OK;
    }

    mcf->request_id_index = ngx_http_get_variable_index(cf, &name);
    if (mcf->request_id_index == NGX_ERROR) {
        return NGX_ERROR;
    }

    mcf->http_cookie_index = ngx_http_get_variable_index(cf, &cookie);
    if (mcf->http_cookie_index == NGX_ERROR) {
        return NGX_ERROR;
    }

#if (NGX_HTTP_SSL)
    mcf->ssl_ciphers_index = ngx_http_get_variable_index(cf, &ciphers);
    mcf->ssl_protocol_index = ngx_http_get_variable_index(cf, &protocol);
    if (mcf->ssl_ciphers_index == NGX_ERROR
        || mcf->ssl_protocol_index == NGX_ERROR)
    {
        return NGX_ERROR;
    }
#endif

    if (mcf->zone != NULL) {
        ngx_http_next_header_filter = ngx_http_top_header_filter;
        ngx_http_top_header_filter = ngx_http_coleice_header_filter;
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_SERVER_REWRITE_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_coleice_endpoint_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_coleice_gate_handler;

    ngx_log_error(NGX_LOG_NOTICE, cf->log, 0, "coleice %*s enabled",
                  coleice_version().len, coleice_version().data);

    return NGX_OK;
}
