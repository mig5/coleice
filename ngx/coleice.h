/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * C interface to the Coleice core (core/src/ffi.rs).
 *
 * Only plain bytes cross this boundary. Input slices are borrowed for the
 * duration of a call. Output buffers are allocated with the caller's
 * allocator (an nginx pool); static outputs (CSP, reasons, assets) live for
 * the life of the process. Nothing needs freeing except the key set.
 */

#ifndef COLEICE_H
#define COLEICE_H

#include <stddef.h>
#include <stdint.h>

#define COLEICE_DEFAULT_DIFFICULTY  6
#define COLEICE_DEFAULT_COST        14      /* 2^14 * 128 bytes = 2 MiB */
#define COLEICE_MIN_COST            10
#define COLEICE_MAX_COST            15      /* 4 MiB: scrypt with r = 1 */
#define COLEICE_MAX_DIFFICULTY      32
#define COLEICE_MAX_SECRET_LEN      4096
#define COLEICE_MAX_VERIFY_BODY     4096
#define COLEICE_NONCE_LEN           16
#define COLEICE_CLEARANCE_ID_LEN    16
#define COLEICE_CLEARANCE_LEN       134     /* encoded clearance cookie value */
#define COLEICE_FLAG_PROBES_OK      1
#define COLEICE_REP_MAX_BYTES       134217728  /* largest reputation database */
#define COLEICE_CHALLENGE_TTL       120     /* core/src/lib.rs CHALLENGE_TTL */
#define COLEICE_CLOCK_SKEW          60      /* core/src/lib.rs CLOCK_SKEW */

/* coleice_tls_assess() verdicts. */
#define COLEICE_TLS_NONE        0
#define COLEICE_TLS_OTHER       1
#define COLEICE_TLS_CONSISTENT  2
#define COLEICE_TLS_MISMATCH    3

/* Return codes. */
#define COLEICE_OK       0
#define COLEICE_RETRY    1
#define COLEICE_INVALID  2
#define COLEICE_ERROR   -1

typedef struct coleice_keys_s  coleice_keys_t;

typedef struct {
    const uint8_t  *data;
    size_t          len;
} coleice_slice_t;

typedef struct {
    uint8_t        *data;
    size_t          len;
} coleice_buf_t;

/* Returns `size` writable bytes, or NULL. */
typedef void *(*coleice_alloc_pt)(void *ctx, size_t size);

typedef struct {
    coleice_slice_t  addr;        /* 4 or 16 raw bytes; empty otherwise */
    coleice_slice_t  user_agent;
    coleice_slice_t  host;
    uint8_t          v4_prefix;
    uint8_t          v6_prefix;
} coleice_client_t;

typedef struct {
    uint64_t         now;
    uint8_t          difficulty;
    uint8_t          cost;         /* log2 of scrypt's N; 0: plain SHA-256 */
    uint8_t          random[COLEICE_NONCE_LEN];
    coleice_slice_t  return_uri;
    coleice_slice_t  tpl;          /* empty: built-in template */
    coleice_slice_t  prefix;       /* endpoint path prefix, ends with '/' */
    coleice_slice_t  host;
    coleice_slice_t  request_id;
} coleice_page_t;

typedef struct {
    uint8_t          id[COLEICE_CLEARANCE_ID_LEN];
    uint8_t          flags;        /* COLEICE_FLAG_* */
    uint64_t         expires_at;
    uint64_t         issued_at;
    uint8_t          difficulty;   /* of the challenge solved for it */
    uint8_t          cost;         /* memory cost of that challenge */
} coleice_clearance_t;

typedef struct {
    coleice_slice_t  content_type;
    coleice_slice_t  body;
} coleice_asset_t;

coleice_keys_t *coleice_keys_new(void);

/* 0: added; 1: shorter than 32 bytes; 2: too long; -1: bad arguments. */
int coleice_keys_add(coleice_keys_t *keys, coleice_slice_t secret);

void coleice_keys_free(coleice_keys_t *keys);

/* 1 if `cookie` is a valid clearance for this client at `now` (with `info`
 * filled in when not NULL), else 0. */
int coleice_clearance_check(const coleice_keys_t *keys,
    const coleice_client_t *client, coleice_slice_t cookie, uint64_t now,
    coleice_clearance_t *info);

/* Does the TLS handshake fit the browser the User-Agent claims to be?
 * `ciphers` is $ssl_ciphers, `protocol` is $ssl_protocol. */
int coleice_tls_assess(coleice_slice_t user_agent, coleice_slice_t ciphers,
    coleice_slice_t protocol);

/* COLEICE_OK with `out` set; COLEICE_INVALID for a bad template;
 * COLEICE_ERROR otherwise. */
int coleice_challenge_page(const coleice_keys_t *keys,
    const coleice_client_t *client, const coleice_page_t *page,
    coleice_alloc_pt alloc, void *alloc_ctx, coleice_buf_t *out);

/* COLEICE_OK: `cookie`, `location` and `probes_ok` set.
 * COLEICE_RETRY: `location` set; send the browser back for a new challenge.
 * COLEICE_INVALID: `reason` set to a static message.
 * COLEICE_ERROR: allocation or argument failure.
 * With `enforce_probes`, a wrong browser probe answer is COLEICE_INVALID. */
int coleice_verify(const coleice_keys_t *keys, const coleice_client_t *client,
    coleice_slice_t body, uint64_t now, uint64_t ttl, uint8_t enforce_probes,
    coleice_alloc_pt alloc, void *alloc_ctx,
    coleice_buf_t *cookie, coleice_buf_t *location, uint8_t *probes_ok,
    coleice_slice_t *reason);

/* 1 if verifying `body` would cost a memory-hard proof-of-work attempt
 * (it passes the form, MAC, age and binding checks), with `id` set to the
 * id of the clearance it would earn; else 0. */
int coleice_verify_needs_work(const coleice_keys_t *keys,
    const coleice_client_t *client, coleice_slice_t body, uint64_t now,
    uint8_t id[COLEICE_CLEARANCE_ID_LEN]);

/* COLEICE_OK, or COLEICE_INVALID with `reason` set to a static message. */
int coleice_template_check(coleice_slice_t tpl, coleice_slice_t *reason);

/* 1 and `out` set if an asset has this file name, else 0. */
int coleice_asset_find(coleice_slice_t name, coleice_asset_t *out);

/* IP reputation (see core/src/reputation.rs). */
typedef struct {
    uint32_t         asn;
    uint32_t         flags;
} coleice_rep_t;

#define COLEICE_REP_MAX_FLAGS  32

int coleice_reputation_valid(coleice_slice_t db);
/* When `db` was compiled (Unix seconds); 0 if it is not valid. */
uint64_t coleice_reputation_generated_at(coleice_slice_t db);
int coleice_reputation_lookup(coleice_slice_t db, coleice_slice_t addr,
    coleice_rep_t *out);
uint32_t coleice_reputation_score(uint32_t flags);
coleice_slice_t coleice_reputation_flag_name(uint32_t bit);

coleice_slice_t coleice_page_csp(void);
coleice_slice_t coleice_asset_csp(void);
coleice_slice_t coleice_version(void);

#endif /* COLEICE_H */
