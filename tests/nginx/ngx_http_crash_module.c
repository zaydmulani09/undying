#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

static ngx_uint_t hits;

static char *set_hits(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_crash(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

static ngx_command_t commands[] = {
    {ngx_string("hits"), NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS, set_hits, 0, 0, NULL},
    {ngx_string("crash"), NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS, set_crash, 0, 0, NULL},
    ngx_null_command};

static ngx_http_module_t ctx = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL};

ngx_module_t ngx_http_crash_module = {
    NGX_MODULE_V1, &ctx, commands, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING};

static ngx_int_t send_text(ngx_http_request_t *r, u_char *text, size_t len) {
    ngx_int_t rc;
    ngx_buf_t *b;
    ngx_chain_t out;
    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = len;
    ngx_str_set(&r->headers_out.content_type, "text/plain");
    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) return rc;
    b = ngx_create_temp_buf(r->pool, len);
    if (b == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;
    b->last = ngx_cpymem(b->pos, text, len);
    b->last_buf = 1;
    b->last_in_chain = 1;
    out.buf = b;
    out.next = NULL;
    return ngx_http_output_filter(r, &out);
}

static ngx_int_t hits_handler(ngx_http_request_t *r) {
    u_char buf[32];
    hits++;
    u_char *end = ngx_sprintf(buf, "%ui\n", hits);
    return send_text(r, buf, end - buf);
}

static ngx_int_t crash_handler(ngx_http_request_t *r) {
    ngx_str_t *name = NULL;
    ngx_str_t value;
    if (ngx_http_arg(r, (u_char *)"name", 4, &value) == NGX_OK) name = &value;
    u_char buf[64];
    u_char *end = ngx_sprintf(buf, "hello %V\n", name);
    return send_text(r, buf, end - buf);
}

static char *set_hits(ngx_conf_t *cf, ngx_command_t *cmd, void *conf) {
    ngx_http_core_loc_conf_t *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = hits_handler;
    return NGX_CONF_OK;
}

static char *set_crash(ngx_conf_t *cf, ngx_command_t *cmd, void *conf) {
    ngx_http_core_loc_conf_t *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = crash_handler;
    return NGX_CONF_OK;
}
