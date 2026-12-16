#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char window[32];
    char tool[32];
    char bar[40];
    char left[32];
    long left_pct;
    char time_left[32];
    char resets[64];
    int is_weekly;
} Row;

typedef struct {
    const char *host;
    const char *request;
    char *body;
    int ok;
    char err[128];
} HttpJob;

static char *read_file_str(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 1024 * 1024) {
        fclose(f);
        return NULL;
    }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static const char *skip_ws(const char *p) {
    while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    return p;
}

/* Find `"key":` at top level of object [start, end) (start points to '{') and return value start. */
static const char *json_find_key(const char *start, const char *end, const char *key) {
    size_t klen = strlen(key);
    const char *p = start;
    int depth = 0;
    while (p < end) {
        if (*p == '"') {
            const char *q = p + 1;
            while (q < end && *q != '"') {
                if (*q == '\\' && q + 1 < end) q++;
                q++;
            }
            if (q >= end) break;
            if (depth == 1 && (size_t)(q - (p + 1)) == klen && memcmp(p + 1, key, klen) == 0) {
                const char *after = skip_ws(q + 1);
                if (after < end && *after == ':') {
                    return skip_ws(after + 1);
                }
            }
            p = q + 1;
        } else {
            if (*p == '{' || *p == '[') depth++;
            else if (*p == '}' || *p == ']') depth--;
            p++;
        }
    }
    return NULL;
}

/* Find matching '}' or ']' starting at p (which must point to '{' or '['). */
static const char *json_match_brace(const char *p, const char *end) {
    char open = *p, close = (open == '{') ? '}' : ']';
    int depth = 0;
    int in_str = 0;
    while (p < end) {
        if (in_str) {
            if (*p == '\\' && p + 1 < end) p++;
            else if (*p == '"') in_str = 0;
        } else {
            if (*p == '"') in_str = 1;
            else if (*p == open) depth++;
            else if (*p == close) {
                depth--;
                if (depth == 0) return p + 1;
            }
        }
        p++;
    }
    return NULL;
}

static int json_read_str(const char *val, char *out, size_t out_sz) {
    if (!val || *val != '"') return 0;
    const char *p = val + 1;
    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++;
        if (i + 1 < out_sz) out[i++] = *p;
        p++;
    }
    out[i] = '\0';
    return *p == '"';
}

static int json_read_double(const char *val, double *out) {
    if (!val) return 0;
    char *endp = NULL;
    double v = strtod(val, &endp);
    if (endp == val) return 0;
    *out = v;
    return 1;
}

static char *decode_chunked(const char *src, size_t len) {
    char *out = malloc(len + 1);
    if (!out) return NULL;
    size_t out_i = 0;
    const char *p = src, *end = src + len;
    while (p < end) {
        char *next = NULL;
        unsigned long chunk_len = strtoul(p, &next, 16);
        if (next == p) break;
        const char *crlf = strstr(next, "\r\n");
        if (!crlf) break;
        p = crlf + 2;
        if (chunk_len == 0) break;
        if (p + chunk_len > end) chunk_len = (unsigned long)(end - p);
        memcpy(out + out_i, p, chunk_len);
        out_i += chunk_len;
        p += chunk_len;
        if (p + 2 <= end && p[0] == '\r' && p[1] == '\n') p += 2;
    }
    out[out_i] = '\0';
    return out;
}

static SSL_CTX *g_ssl_ctx = NULL;

static void *http_worker(void *arg) {
    HttpJob *job = (HttpJob *)arg;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(job->host, "443", &hints, &res) != 0) {
        snprintf(job->err, sizeof(job->err), "DNS failed for %s", job->host);
        return NULL;
    }

    int fd = -1;
    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {.tv_sec = 10, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        snprintf(job->err, sizeof(job->err), "connect failed for %s", job->host);
        return NULL;
    }

    SSL *ssl = SSL_new(g_ssl_ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, job->host);
    SSL_set1_host(ssl, job->host);
    if (SSL_connect(ssl) <= 0) {
        snprintf(job->err, sizeof(job->err), "TLS handshake failed for %s", job->host);
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    size_t req_len = strlen(job->request);
    size_t sent = 0;
    while (sent < req_len) {
        int n = SSL_write(ssl, job->request + sent, (int)(req_len - sent));
        if (n <= 0) {
            snprintf(job->err, sizeof(job->err), "SSL_write failed for %s", job->host);
            SSL_free(ssl);
            close(fd);
            return NULL;
        }
        sent += (size_t)n;
    }

    size_t cap = 16384, len = 0;
    char *raw = malloc(cap);
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            raw = realloc(raw, cap);
        }
        int n = SSL_read(ssl, raw + len, 4096);
        if (n <= 0) break;
        len += (size_t)n;
    }
    raw[len] = '\0';

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);

    char *hdr_end = strstr(raw, "\r\n\r\n");
    if (!hdr_end) {
        snprintf(job->err, sizeof(job->err), "malformed HTTP response from %s", job->host);
        free(raw);
        return NULL;
    }

    int status = 0;
    if (sscanf(raw, "HTTP/%*d.%*d %d", &status) != 1 || status < 200 || status >= 300) {
        snprintf(job->err, sizeof(job->err), "HTTP %d from %s", status, job->host);
        free(raw);
        return NULL;
    }

    *hdr_end = '\0';
    int is_chunked = (strcasestr(raw, "Transfer-Encoding: chunked") != NULL);
    const char *body_start = hdr_end + 4;
    size_t body_len = len - (size_t)(body_start - raw);

    if (is_chunked) {
        job->body = decode_chunked(body_start, body_len);
    } else {
        job->body = malloc(body_len + 1);
        memcpy(job->body, body_start, body_len);
        job->body[body_len] = '\0';
    }
    free(raw);
    job->ok = (job->body != NULL);
    return NULL;
}

static time_t parse_iso8601_utc(const char *s) {
    if (!s || !*s) return 0;
    struct tm tm = {0};
    int n = 0;
    if (sscanf(s, "%d-%d-%dT%d:%d:%d%n",
               &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
               &tm.tm_hour, &tm.tm_min, &tm.tm_sec, &n) != 6) {
        return 0;
    }
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    time_t t = timegm(&tm);
    const char *tz = s + n;
    if (*tz == '.') {
        tz++;
        while (isdigit((unsigned char)*tz)) tz++;
    }
    if (*tz == '+' || *tz == '-') {
        int sign = (*tz == '+') ? 1 : -1;
        int oh = 0, om = 0;
        if (sscanf(tz + 1, "%2d:%2d", &oh, &om) >= 1) {
            t -= sign * (oh * 3600 + om * 60);
        }
    }
    return t;
}

static void make_bar(long pct, int color, const char *fg, char *out, size_t out_sz) {
    static const char *partials[8] = {
        " ",            /* 0/8 */
        "\xe2\x96\x8f", /* ▏ 1/8 */
        "\xe2\x96\x8e", /* ▎ 2/8 */
        "\xe2\x96\x8d", /* ▍ 3/8 */
        "\xe2\x96\x8c", /* ▌ 4/8 */
        "\xe2\x96\x8b", /* ▋ 5/8 */
        "\xe2\x96\x8a", /* ▊ 6/8 */
        "\xe2\x96\x89"  /* ▉ 7/8 */
    };
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;

    if (!color) {
        long filled = (pct + 5) / 10;
        char *p = out;
        for (long i = 0; i < 10; i++) {
            const char *blk = (i < filled) ? "\xe2\x96\x88" : "\xe2\x96\x91";
            memcpy(p, blk, 3);
            p += 3;
        }
        *p = '\0';
        return;
    }

    long eighths = (pct * 80 + 50) / 100; /* 0..80 */
    long full = eighths / 8;
    long rem = eighths % 8;
    size_t pos = 0;
    pos += (size_t)snprintf(out + pos, out_sz - pos, "%s\033[48;2;75;85;99m", fg);
    for (long i = 0; i < 10 && pos + 8 < out_sz; i++) {
        const char *blk = (i < full) ? "\xe2\x96\x88"
                        : (i == full && rem > 0) ? partials[rem]
                        : " ";
        size_t blen = strlen(blk);
        memcpy(out + pos, blk, blen);
        pos += blen;
    }
    snprintf(out + pos, out_sz - pos, "\033[0m");
}

static void format_row_times(Row *r, time_t reset_epoch, time_t now, long dur_secs) {
    if (reset_epoch <= 0) {
        snprintf(r->time_left, sizeof(r->time_left), "-");
        snprintf(r->resets, sizeof(r->resets), "-");
        return;
    }
    long rem = (long)(reset_epoch - now);
    if (rem < 0) rem = 0;
    if (dur_secs > 0) {
        long pct = (rem * 100 + dur_secs / 2) / dur_secs;
        if (pct > 100) pct = 100;
        snprintf(r->time_left, sizeof(r->time_left), "%ld%%", pct);
    } else {
        snprintf(r->time_left, sizeof(r->time_left), "-");
    }

    struct tm local_tm;
    localtime_r(&reset_epoch, &local_tm);
    char datebuf[24];
    strftime(datebuf, sizeof(datebuf), "%b %d %H:%M", &local_tm);

    long days = rem / 86400;
    long hours = (rem % 86400) / 3600;
    long mins = (rem % 3600) / 60;
    if (days > 0) {
        snprintf(r->resets, sizeof(r->resets), "%s (%ldd %ldh)", datebuf, days, hours);
    } else if (hours > 0) {
        snprintf(r->resets, sizeof(r->resets), "%s (%ldh %ldm)", datebuf, hours, mins);
    } else {
        snprintf(r->resets, sizeof(r->resets), "%s (%ldm)", datebuf, mins);
    }
}

static void parse_claude(const char *json, time_t now, Row *rows, int *nrows) {
    static const struct {
        const char *key;
        const char *label;
        long dur_secs;
        int is_weekly;
    } specs[2] = {
        {"seven_day", "Weekly", 604800, 1},
        {"five_hour", "5h",     18000,  0},
    };
    const char *end = json + strlen(json);
    for (int i = 0; i < 2; i++) {
        const char *w = json_find_key(json, end, specs[i].key);
        if (!w || *w != '{') continue;
        const char *w_end = json_match_brace(w, end);
        if (!w_end) continue;

        double used = 0;
        if (!json_read_double(json_find_key(w, w_end, "utilization"), &used)) continue;

        char reset_str[64] = "";
        json_read_str(json_find_key(w, w_end, "resets_at"), reset_str, sizeof(reset_str));

        Row r = {0};
        snprintf(r.window, sizeof(r.window), "%s", specs[i].label);
        r.is_weekly = specs[i].is_weekly;
        snprintf(r.tool, sizeof(r.tool), "claude");
        long left = 100 - lround(used);
        if (left < 0) left = 0;
        if (left > 100) left = 100;
        r.left_pct = left;
        snprintf(r.left, sizeof(r.left), "%ld%%", left);
        format_row_times(&r, parse_iso8601_utc(reset_str), now, specs[i].dur_secs);
        rows[(*nrows)++] = r;
    }
}

static void parse_codex(const char *json, time_t now, Row *rows, int *nrows) {
    const char *end = json + strlen(json);
    const char *rl = json_find_key(json, end, "rate_limit");
    if (!rl || *rl != '{') return;
    const char *rl_end = json_match_brace(rl, end);
    if (!rl_end) return;

    const char *keys[2] = {"primary_window", "secondary_window"};
    for (int i = 0; i < 2; i++) {
        const char *w = json_find_key(rl, rl_end, keys[i]);
        if (!w || *w != '{') continue;
        const char *w_end = json_match_brace(w, rl_end);
        if (!w_end) continue;

        double used = 0, dur = 0, reset_at = 0;
        if (!json_read_double(json_find_key(w, w_end, "used_percent"), &used)) continue;
        if (!json_read_double(json_find_key(w, w_end, "limit_window_seconds"), &dur)) continue;
        if (!json_read_double(json_find_key(w, w_end, "reset_at"), &reset_at)) continue;

        Row r = {0};
        long durs = (long)dur;
        if (durs == 604800) {
            snprintf(r.window, sizeof(r.window), "Weekly");
            r.is_weekly = 1;
        } else if (durs == 18000) {
            snprintf(r.window, sizeof(r.window), "5h");
        } else {
            snprintf(r.window, sizeof(r.window), "%ldm", durs / 60);
        }
        snprintf(r.tool, sizeof(r.tool), "codex");
        long left = 100 - lround(used);
        if (left < 0) left = 0;
        r.left_pct = left;
        snprintf(r.left, sizeof(r.left), "%ld%%", left);
        format_row_times(&r, (time_t)reset_at, now, durs);
        rows[(*nrows)++] = r;
    }
}

static void parse_agy(const char *json, time_t now, Row *rows, int *nrows) {
    const char *end = json + strlen(json);
    const char *groups = json_find_key(json, end, "groups");
    if (!groups || *groups != '[') return;
    const char *groups_end = json_match_brace(groups, end);
    if (!groups_end) return;

    const char *p = groups + 1;
    while (p < groups_end) {
        p = skip_ws(p);
        if (*p != '{') { p++; continue; }
        const char *g_end = json_match_brace(p, groups_end);
        if (!g_end) break;

        char dname[64] = "";
        json_read_str(json_find_key(p, g_end, "displayName"), dname, sizeof(dname));
        if (strcasestr(dname, "Gemini") == NULL) {
            p = g_end;
            continue;
        }
        const char *tool_name = "agy";

        const char *buckets = json_find_key(p, g_end, "buckets");
        if (buckets && *buckets == '[') {
            const char *b_arr_end = json_match_brace(buckets, g_end);
            const char *bp = buckets + 1;
            while (bp < b_arr_end) {
                bp = skip_ws(bp);
                if (*bp != '{') { bp++; continue; }
                const char *b_end = json_match_brace(bp, b_arr_end);
                if (!b_end) break;

                char win[16] = "", reset_str[48] = "";
                double rem_frac = 0;
                json_read_str(json_find_key(bp, b_end, "window"), win, sizeof(win));
                json_read_str(json_find_key(bp, b_end, "resetTime"), reset_str, sizeof(reset_str));
                if (json_read_double(json_find_key(bp, b_end, "remainingFraction"), &rem_frac)) {
                    Row r = {0};
                    long durs = 0;
                    if (strcmp(win, "weekly") == 0) {
                        snprintf(r.window, sizeof(r.window), "Weekly");
                        r.is_weekly = 1;
                        durs = 604800;
                    } else if (strcmp(win, "5h") == 0) {
                        snprintf(r.window, sizeof(r.window), "5h");
                        durs = 18000;
                    } else {
                        snprintf(r.window, sizeof(r.window), "%s", win);
                    }
                    snprintf(r.tool, sizeof(r.tool), "%s", tool_name);
                    long left = lround(rem_frac * 100.0);
                    if (left < 0) left = 0;
                    r.left_pct = left;
                    snprintf(r.left, sizeof(r.left), "%ld%%", left);
                    format_row_times(&r, parse_iso8601_utc(reset_str), now, durs);
                    rows[(*nrows)++] = r;
                }
                bp = b_end;
            }
        }
        p = g_end;
    }
}

static char *read_claude_creds(const char *home) {
    char claude_path[512];
    snprintf(claude_path, sizeof(claude_path), "%s/.claude/.credentials.json", home);
    char *data = read_file_str(claude_path);
    if (data) return data;
#ifdef __APPLE__
    FILE *p = popen("security find-generic-password -s 'Claude Code-credentials' -w 2>/dev/null", "r");
    if (!p) return NULL;
    char *buf = malloc(16384);
    if (!buf) {
        pclose(p);
        return NULL;
    }
    size_t n = fread(buf, 1, 16383, p);
    pclose(p);
    if (n == 0) {
        free(buf);
        return NULL;
    }
    buf[n] = '\0';
    return buf;
#else
    return NULL;
#endif
}

int main(void) {
    const char *home = getenv("HOME");
    if (!home) return 1;

    char codex_path[512], agy_path[512];
    snprintf(codex_path, sizeof(codex_path), "%s/.codex/auth.json", home);
    snprintf(agy_path, sizeof(agy_path), "%s/.gemini/antigravity-cli/antigravity-oauth-token", home);

    char *claude_auth = read_claude_creds(home);
    char *codex_auth = read_file_str(codex_path);
    char *agy_auth = read_file_str(agy_path);
    if (!claude_auth && !codex_auth && !agy_auth) {
        fprintf(stderr, "error: failed to read auth files\n");
        return 1;
    }

    char claude_tok[4096] = "", codex_tok[4096] = "", codex_acc[128] = "", agy_tok[4096] = "";
    if (claude_auth) {
        const char *cl_end = claude_auth + strlen(claude_auth);
        const char *oauth = json_find_key(claude_auth, cl_end, "claudeAiOauth");
        if (oauth) {
            const char *o_end = json_match_brace(oauth, cl_end);
            if (o_end) {
                json_read_str(json_find_key(oauth, o_end, "accessToken"), claude_tok, sizeof(claude_tok));
            }
        }
    }

    if (codex_auth) {
        const char *c_end = codex_auth + strlen(codex_auth);
        const char *tokens = json_find_key(codex_auth, c_end, "tokens");
        if (tokens) {
            const char *t_end = json_match_brace(tokens, c_end);
            if (t_end) {
                json_read_str(json_find_key(tokens, t_end, "access_token"), codex_tok, sizeof(codex_tok));
                json_read_str(json_find_key(tokens, t_end, "account_id"), codex_acc, sizeof(codex_acc));
            }
        }
    }

    if (agy_auth) {
        const char *a_end = agy_auth + strlen(agy_auth);
        const char *atoken = json_find_key(agy_auth, a_end, "token");
        if (atoken) {
            const char *at_end = json_match_brace(atoken, a_end);
            if (at_end) {
                json_read_str(json_find_key(atoken, at_end, "access_token"), agy_tok, sizeof(agy_tok));
            }
        }
    }

    free(claude_auth);
    free(codex_auth);
    free(agy_auth);

    char claude_req[8192], codex_req[8192], agy_req[8192];
    if (claude_tok[0]) {
        snprintf(claude_req, sizeof(claude_req),
                 "GET /api/oauth/usage HTTP/1.1\r\n"
                 "Host: api.anthropic.com\r\n"
                 "Authorization: Bearer %s\r\n"
                 "anthropic-beta: oauth-2025-04-20\r\n"
                 "User-Agent: claude-code/2.1.348\r\n"
                 "Content-Type: application/json\r\n"
                 "Connection: close\r\n\r\n",
                 claude_tok);
    }
    if (codex_tok[0]) {
        snprintf(codex_req, sizeof(codex_req),
                 "GET /backend-api/wham/usage HTTP/1.1\r\n"
                 "Host: chatgpt.com\r\n"
                 "Authorization: Bearer %s\r\n"
                 "ChatGPT-Account-Id: %s\r\n"
                 "User-Agent: codex-cli\r\n"
                 "Connection: close\r\n\r\n",
                 codex_tok, codex_acc);
    }
    if (agy_tok[0]) {
        snprintf(agy_req, sizeof(agy_req),
                 "POST /v1internal:retrieveUserQuotaSummary HTTP/1.1\r\n"
                 "Host: cloudcode-pa.googleapis.com\r\n"
                 "Authorization: Bearer %s\r\n"
                 "Content-Type: application/json\r\n"
                 "User-Agent: antigravity\r\n"
                 "Content-Length: 2\r\n"
                 "Connection: close\r\n\r\n{}",
                 agy_tok);
    }

    g_ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_default_verify_paths(g_ssl_ctx);
    SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_PEER, NULL);

    HttpJob job_claude = {.host = "api.anthropic.com", .request = claude_req};
    HttpJob job_codex = {.host = "chatgpt.com", .request = codex_req};
    HttpJob job_agy = {.host = "cloudcode-pa.googleapis.com", .request = agy_req};

    pthread_t t_claude, t_codex, t_agy;
    int run_claude = (claude_tok[0] != '\0');
    int run_codex = (codex_tok[0] != '\0');
    int run_agy = (agy_tok[0] != '\0');

    if (run_claude) pthread_create(&t_claude, NULL, http_worker, &job_claude);
    if (run_codex) pthread_create(&t_codex, NULL, http_worker, &job_codex);
    if (run_agy) pthread_create(&t_agy, NULL, http_worker, &job_agy);

    if (run_claude) pthread_join(t_claude, NULL);
    if (run_codex) pthread_join(t_codex, NULL);
    if (run_agy) pthread_join(t_agy, NULL);

    time_t now = time(NULL);
    Row rows[32];
    int nrows = 0;

    if (run_claude) {
        if (job_claude.ok) {
            parse_claude(job_claude.body, now, rows, &nrows);
        } else {
            fprintf(stderr, "error: claude: %s\n", job_claude.err);
        }
    }
    if (run_codex) {
        if (job_codex.ok) {
            parse_codex(job_codex.body, now, rows, &nrows);
        } else {
            fprintf(stderr, "error: codex: %s\n", job_codex.err);
        }
    }
    if (run_agy) {
        if (job_agy.ok) {
            parse_agy(job_agy.body, now, rows, &nrows);
        } else {
            fprintf(stderr, "error: agy: %s\n", job_agy.err);
        }
    }

    free(job_claude.body);
    free(job_codex.body);
    free(job_agy.body);
    SSL_CTX_free(g_ssl_ctx);

    const char *hdr[4] = {"Tool", "Left", "Time Left", "Resets"};
    int w[4] = {(int)strlen(hdr[0]), (int)strlen(hdr[1]),
                (int)strlen(hdr[2]), (int)strlen(hdr[3])};
    for (int i = 0; i < nrows; i++) {
        int l0 = (int)strlen(rows[i].tool);
        int l1 = (int)strlen(rows[i].left);
        int l2 = (int)strlen(rows[i].time_left);
        int l3 = (int)strlen(rows[i].resets);
        if (l0 > w[0]) w[0] = l0;
        if (l1 > w[1]) w[1] = l1;
        if (l2 > w[2]) w[2] = l2;
        if (l3 > w[3]) w[3] = l3;
    }

    int color = isatty(STDOUT_FILENO) && !getenv("NO_COLOR");
    const char *bold = color ? "\033[1m" : "";
    const char *dim = color ? "\033[2m" : "";
    const char *rst = color ? "\033[0m" : "";

    printf("%s%-*s  %-10s  %*s  %*s  %-*s%s\n",
           bold, w[0], hdr[0], "", w[1], hdr[1], w[2], hdr[2], w[3], hdr[3], rst);
    fputs(dim, stdout);
    for (int k = 0; k < w[0]; k++) putchar('-');
    printf("  ----------  ");
    for (int c = 1; c < 4; c++) {
        for (int k = 0; k < w[c]; k++) putchar('-');
        if (c < 3) printf("  ");
    }
    printf("%s\n", rst);

    for (int pass = 1; pass >= 0; pass--) {
        int printed_hdr = 0;
        for (int i = 0; i < nrows; i++) {
            if (rows[i].is_weekly != pass) continue;
            if (!printed_hdr) {
                if (pass == 0) putchar('\n');
                printf("%s%s%s\n", bold, pass ? "Weekly" : "5h", rst);
                printed_hdr = 1;
            }
            const char *bar_col = "";
            if (color) {
                bar_col = (rows[i].left_pct >= 50) ? "\033[38;2;96;165;250m"
                        : (rows[i].left_pct >= 20) ? "\033[38;2;251;191;36m"
                        : "\033[38;2;248;113;113m";
            }
            char bar[128];
            make_bar(rows[i].left_pct, color, bar_col, bar, sizeof(bar));
            printf("%-*s  %s  %*s  %*s  %-*s\n",
                   w[0], rows[i].tool,
                   bar,
                   w[1], rows[i].left,
                   w[2], rows[i].time_left,
                   w[3], rows[i].resets);
        }
    }

    int all_ok = (!run_claude || job_claude.ok) && (!run_codex || job_codex.ok) && (!run_agy || job_agy.ok);
    return (nrows > 0 && all_ok) ? 0 : 1;
}
