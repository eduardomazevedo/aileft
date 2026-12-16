#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { MAX_ROWS = 32, MAX_RESPONSE = 1024 * 1024 };

typedef struct {
    char window[32];
    char tool[32];
    char left[32];
    long left_pct;
    char time_left[32];
    char resets[64];
} Row;

typedef struct {
    const char *host;
    const char *request;
    char *body;
    int ok;
    int status;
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
        if (i + 1 >= out_sz || (unsigned char)*p < 32) {
            out[0] = '\0';
            return 0;
        }
        out[i++] = *p;
        p++;
    }
    out[i] = '\0';
    if (*p == '"') return 1;
    out[0] = '\0';
    return 0;
}

static int json_read_double(const char *val, double *out) {
    if (!val) return 0;
    char *endp = NULL;
    double v = strtod(val, &endp);
    if (endp == val || !isfinite(v)) return 0;
    endp = (char *)skip_ws(endp);
    if (*endp != ',' && *endp != '}' && *endp != ']') return 0;
    *out = v;
    return 1;
}

static char *decode_chunked(const char *src, size_t len) {
    char *out = malloc(len + 1);
    if (!out) return NULL;
    size_t out_i = 0;
    const char *p = src, *end = src + len;
    while (p < end && isxdigit((unsigned char)*p)) {
        char *next;
        errno = 0;
        unsigned long chunk_len = strtoul(p, &next, 16);
        if (errno == ERANGE || (*next != ';' && *next != '\r')) break;
        const char *crlf = strstr(next, "\r\n");
        if (!crlf) break;
        p = crlf + 2;
        if (chunk_len == 0) {
            out[out_i] = '\0';
            return out;
        }
        if ((size_t)(end - p) < 2 || chunk_len > (size_t)(end - p) - 2) break;
        if (memcmp(p + chunk_len, "\r\n", 2) != 0) break;
        memcpy(out + out_i, p, chunk_len);
        out_i += chunk_len;
        p += chunk_len + 2;
    }
    free(out);
    return NULL;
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
    if (!ssl || !SSL_set_fd(ssl, fd) || !SSL_set_tlsext_host_name(ssl, job->host) ||
        !SSL_set1_host(ssl, job->host) || SSL_connect(ssl) <= 0) {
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
    while (raw) {
        if (len + 4096 + 1 > cap) {
            char *larger = cap < MAX_RESPONSE ? realloc(raw, cap * 2) : NULL;
            if (!larger) {
                free(raw);
                raw = NULL;
                break;
            }
            raw = larger;
            cap *= 2;
        }
        int n = SSL_read(ssl, raw + len, 4096);
        if (n <= 0) break;
        len += (size_t)n;
    }

    SSL_free(ssl);
    close(fd);
    if (!raw) {
        snprintf(job->err, sizeof(job->err), "could not buffer response from %s", job->host);
        return NULL;
    }
    raw[len] = '\0';

    char *hdr_end = strstr(raw, "\r\n\r\n");
    if (!hdr_end) {
        snprintf(job->err, sizeof(job->err), "malformed HTTP response from %s", job->host);
        free(raw);
        return NULL;
    }

    int status = 0;
    if (sscanf(raw, "HTTP/%*d.%*d %d", &status) != 1 || status < 200 || status >= 300) {
        job->status = status;
        snprintf(job->err, sizeof(job->err), "HTTP %d from %s", status, job->host);
        free(raw);
        return NULL;
    }
    job->status = status;

    *hdr_end = '\0';
    int is_chunked = (strcasestr(raw, "Transfer-Encoding: chunked") != NULL);
    const char *body_start = hdr_end + 4;
    size_t body_len = len - (size_t)(body_start - raw);

    if (is_chunked) {
        job->body = decode_chunked(body_start, body_len);
    } else {
        job->body = malloc(body_len + 1);
        if (job->body) memcpy(job->body, body_start, body_len + 1);
    }
    free(raw);
    job->ok = (job->body != NULL);
    if (!job->ok) snprintf(job->err, sizeof(job->err), "invalid or oversized response");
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
        long pct = rem >= dur_secs ? 100 : lround(100.0 * rem / dur_secs);
        snprintf(r->time_left, sizeof(r->time_left), "%ld%%", pct);
    } else {
        snprintf(r->time_left, sizeof(r->time_left), "-");
    }

    struct tm local_tm;
    char datebuf[24] = "-";
    if (!localtime_r(&reset_epoch, &local_tm)) {
        format_row_times(r, 0, now, dur_secs);
        return;
    }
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
    } specs[2] = {
        {"seven_day", "Weekly", 604800},
        {"five_hour", "5h",     18000},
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
        snprintf(r.tool, sizeof(r.tool), "claude");
        long left = 100 - lround(fmin(100.0, fmax(0.0, used)));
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
        json_read_double(json_find_key(w, w_end, "reset_at"), &reset_at);
        if (dur <= 0 || dur >= (double)LONG_MAX) continue;
        if (reset_at <= 0 || reset_at >= (double)LONG_MAX) reset_at = 0;

        Row r = {0};
        long durs = (long)dur;
        if (durs == 604800) {
            snprintf(r.window, sizeof(r.window), "Weekly");
        } else if (durs == 18000) {
            snprintf(r.window, sizeof(r.window), "5h");
        } else {
            snprintf(r.window, sizeof(r.window), "%ldm", durs / 60);
        }
        snprintf(r.tool, sizeof(r.tool), "codex");
        long left = 100 - lround(fmin(100.0, fmax(0.0, used)));
        r.left_pct = left;
        snprintf(r.left, sizeof(r.left), "%ld%%", left);
        format_row_times(&r, (time_t)reset_at, now, durs);
        rows[(*nrows)++] = r;
    }
}

static void parse_agy(const char *json, time_t now, Row *rows, int *nrows) {
    const char *end = json + strlen(json);
    const char *groups = json_find_key(json, end, "groups");
    const char *groups_scope_end = end;
    if (!groups || *groups != '[') {
        const char *cmd = json_find_key(json, end, "command");
        if (cmd && *cmd == '{') {
            const char *cmd_end = json_match_brace(cmd, end);
            const char *data = cmd_end ? json_find_key(cmd, cmd_end, "data") : NULL;
            if (data && *data == '{') {
                const char *data_end = json_match_brace(data, cmd_end);
                if (data_end) {
                    groups = json_find_key(data, data_end, "groups");
                    groups_scope_end = data_end;
                }
            }
        }
    }
    if (!groups || *groups != '[') return;
    const char *groups_end = json_match_brace(groups, groups_scope_end);
    if (!groups_end) return;

    const char *p = groups + 1;
    while (p < groups_end) {
        p = skip_ws(p);
        if (*p != '{') { p++; continue; }
        const char *g_end = json_match_brace(p, groups_end);
        if (!g_end) break;

        char dname[64] = "";
        const char *dval = json_find_key(p, g_end, "displayName");
        if (!dval) dval = json_find_key(p, g_end, "name");
        json_read_str(dval, dname, sizeof(dname));
        if (strcasestr(dname, "Gemini") == NULL) {
            p = g_end;
            continue;
        }

        const char *buckets = json_find_key(p, g_end, "buckets");
        if (buckets && *buckets == '[') {
            const char *b_arr_end = json_match_brace(buckets, g_end);
            const char *bp = buckets + 1;
            while (b_arr_end && bp < b_arr_end && *nrows < MAX_ROWS) {
                bp = skip_ws(bp);
                if (*bp != '{') { bp++; continue; }
                const char *b_end = json_match_brace(bp, b_arr_end);
                if (!b_end) break;

                char win[16] = "", reset_str[48] = "";
                double rem_frac = 0;
                json_read_str(json_find_key(bp, b_end, "window"), win, sizeof(win));
                const char *rtime = json_find_key(bp, b_end, "resetTime");
                if (!rtime) rtime = json_find_key(bp, b_end, "reset_time");
                json_read_str(rtime, reset_str, sizeof(reset_str));
                const char *rfrac = json_find_key(bp, b_end, "remainingFraction");
                if (!rfrac) rfrac = json_find_key(bp, b_end, "remaining_fraction");
                if (win[0] && json_read_double(rfrac, &rem_frac)) {
                    Row r = {0};
                    long durs = 0;
                    if (strcmp(win, "weekly") == 0) {
                        snprintf(r.window, sizeof(r.window), "Weekly");
                        durs = 604800;
                    } else if (strcmp(win, "5h") == 0) {
                        snprintf(r.window, sizeof(r.window), "5h");
                        durs = 18000;
                    } else {
                        snprintf(r.window, sizeof(r.window), "%s", win);
                    }
                    snprintf(r.tool, sizeof(r.tool), "agy");
                    long left = lround(fmin(1.0, fmax(0.0, rem_frac)) * 100.0);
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

static char *run_cmd_capture(const char *cmd, int timeout_sec, int *exit_code) {
    int pfd[2];
    if (pipe(pfd) != 0) return NULL;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return NULL;
    }
    if (pid == 0) {
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    close(pfd[1]);
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);

    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        close(pfd[0]);
        return NULL;
    }

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int failed = 0;
    int eof = 0;
    int st = 0;
    for (;;) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        long elapsed_ms = (now_ts.tv_sec - start.tv_sec) * 1000L +
                          (now_ts.tv_nsec - start.tv_nsec) / 1000000L;
        long rem_ms = (long)timeout_sec * 1000L - elapsed_ms;
        if (rem_ms <= 0) {
            failed = 1;
            break;
        }
        int delay_ms = (int)(rem_ms > 100 ? 100 : rem_ms);
        if (eof) {
            pid_t waited = waitpid(pid, &st, WNOHANG);
            if (waited == pid) break;
            if (waited < 0 && errno != EINTR) {
                failed = 1;
                break;
            }
            poll(NULL, 0, delay_ms);
            continue;
        }

        struct pollfd pf = {.fd = pfd[0], .events = POLLIN};
        int pr = poll(&pf, 1, delay_ms);
        if (pr == 0 || (pr < 0 && errno == EINTR)) continue;
        if (pr < 0) {
            failed = 1;
            break;
        }
        if (len + 1024 > cap) {
            char *larger = cap < MAX_RESPONSE ? realloc(buf, cap * 2) : NULL;
            if (!larger) {
                failed = 1;
                break;
            }
            buf = larger;
            cap *= 2;
        }
        ssize_t n = read(pfd[0], buf + len, cap - len - 1);
        if (n > 0) len += (size_t)n;
        else if (n == 0) eof = 1;
        else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            failed = 1;
            break;
        }
    }

    close(pfd[0]);
    if (failed) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        free(buf);
        return NULL;
    }
    if (exit_code) *exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    buf[len] = '\0';
    return buf;
}

static char *read_claude_creds(const char *home) {
    char claude_path[512];
    snprintf(claude_path, sizeof(claude_path), "%s/.claude/.credentials.json", home);
    char *data = read_file_str(claude_path);
    if (data) return data;
#ifdef __APPLE__
    int rc = 1;
    char *buf = run_cmd_capture("security find-generic-password -s 'Claude Code-credentials' -w", 5, &rc);
    if (buf && rc == 0 && buf[0]) return buf;
    free(buf);
#endif
    return NULL;
}

static int load_claude_req(const char *home, char *req, size_t req_sz, int *has_file) {
    char *auth = read_claude_creds(home);
    if (!auth) {
        if (has_file) *has_file = 0;
        return 0;
    }
    if (has_file) *has_file = 1;
    char tok[4096] = "";
    const char *end = auth + strlen(auth);
    const char *oauth = json_find_key(auth, end, "claudeAiOauth");
    if (oauth && *oauth == '{') {
        const char *o_end = json_match_brace(oauth, end);
        if (o_end) {
            json_read_str(json_find_key(oauth, o_end, "accessToken"), tok, sizeof(tok));
        }
    }
    free(auth);
    if (!tok[0]) return 0;
    snprintf(req, req_sz,
             "GET /api/oauth/usage HTTP/1.1\r\n"
             "Host: api.anthropic.com\r\n"
             "Authorization: Bearer %s\r\n"
             "anthropic-beta: oauth-2025-04-20\r\n"
             "User-Agent: claude-code/2.1.348\r\n"
             "Content-Type: application/json\r\n"
             "Connection: close\r\n\r\n",
             tok);
    return 1;
}

static int load_codex_req(const char *home, char *req, size_t req_sz, int *has_file) {
    char path[4096];
    const char *codex_home = getenv("CODEX_HOME");
    int path_len = codex_home && *codex_home
        ? snprintf(path, sizeof(path), "%s/auth.json", codex_home)
        : snprintf(path, sizeof(path), "%s/.codex/auth.json", home);
    if (path_len < 0 || (size_t)path_len >= sizeof(path)) return 0;
    char *auth = read_file_str(path);
    if (!auth) {
        if (has_file) *has_file = 0;
        return 0;
    }
    if (has_file) *has_file = 1;
    char tok[4096] = "", acc[128] = "";
    const char *end = auth + strlen(auth);
    const char *tokens = json_find_key(auth, end, "tokens");
    if (tokens && *tokens == '{') {
        const char *t_end = json_match_brace(tokens, end);
        if (t_end) {
            json_read_str(json_find_key(tokens, t_end, "access_token"), tok, sizeof(tok));
            json_read_str(json_find_key(tokens, t_end, "account_id"), acc, sizeof(acc));
        }
    }
    free(auth);
    if (!tok[0]) return 0;
    snprintf(req, req_sz,
             "GET /backend-api/wham/usage HTTP/1.1\r\n"
             "Host: chatgpt.com\r\n"
             "Authorization: Bearer %s\r\n"
             "ChatGPT-Account-Id: %s\r\n"
             "User-Agent: codex-cli\r\n"
             "Connection: close\r\n\r\n",
             tok, acc);
    return 1;
}

static int load_agy_req(const char *home, char *req, size_t req_sz, int *has_file) {
    char path[512];
    snprintf(path, sizeof(path), "%s/.gemini/antigravity-cli/antigravity-oauth-token", home);
    char *auth = read_file_str(path);
    if (!auth) {
        if (has_file) *has_file = 0;
        return 0;
    }
    if (has_file) *has_file = 1;
    char tok[4096] = "";
    const char *end = auth + strlen(auth);
    const char *atoken = json_find_key(auth, end, "token");
    if (atoken && *atoken == '{') {
        const char *at_end = json_match_brace(atoken, end);
        if (at_end) {
            json_read_str(json_find_key(atoken, at_end, "access_token"), tok, sizeof(tok));
        }
    }
    free(auth);
    if (!tok[0]) return 0;
    snprintf(req, req_sz,
             "POST /v1internal:retrieveUserQuotaSummary HTTP/1.1\r\n"
             "Host: cloudcode-pa.googleapis.com\r\n"
             "Authorization: Bearer %s\r\n"
             "Content-Type: application/json\r\n"
             "User-Agent: antigravity\r\n"
             "Content-Length: 2\r\n"
             "Connection: close\r\n\r\n{}",
             tok);
    return 1;
}

static void fallback_agy(HttpJob *job) {
    int rc = 1;
    char *out = run_cmd_capture("agy usage --json", 15, &rc);
    if (out && rc == 0 && strstr(out, "\"groups\"") != NULL) {
        free(job->body);
        job->body = out;
        job->ok = 1;
        return;
    }
    free(out);
    if (!job->err[0]) snprintf(job->err, sizeof(job->err), "agy fallback failed");
}

int main(void) {
    const char *home = getenv("HOME");
    if (!home) return 1;

    char claude_req[8192], codex_req[8192], agy_req[8192];
    int has_claude = 0, has_codex = 0, has_agy = 0;
    int run_claude = load_claude_req(home, claude_req, sizeof(claude_req), &has_claude);
    int run_codex = load_codex_req(home, codex_req, sizeof(codex_req), &has_codex);
    int run_agy = load_agy_req(home, agy_req, sizeof(agy_req), &has_agy);

    HttpJob job_agy = {.host = "cloudcode-pa.googleapis.com", .request = agy_req};
    if (!run_agy) {
        fallback_agy(&job_agy);
        has_agy = has_agy || job_agy.ok;
    }

    if (!has_claude && !has_codex && !has_agy) {
        fprintf(stderr, "error: failed to read auth files\n");
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    g_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_ssl_ctx || !SSL_CTX_set_default_verify_paths(g_ssl_ctx)) {
        fprintf(stderr, "error: could not initialize TLS trust store\n");
        SSL_CTX_free(g_ssl_ctx);
        free(job_agy.body);
        return 1;
    }
    SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_PEER, NULL);

    HttpJob job_claude = {.host = "api.anthropic.com", .request = claude_req};
    HttpJob job_codex = {.host = "chatgpt.com", .request = codex_req};
    HttpJob *jobs[] = {&job_claude, &job_codex, &job_agy};
    int requested[] = {run_claude, run_codex, run_agy};
    int started[3] = {0};
    pthread_t threads[3];
    for (int i = 0; i < 3; i++) {
        if (requested[i]) {
            started[i] = pthread_create(&threads[i], NULL, http_worker, jobs[i]) == 0;
            if (!started[i]) snprintf(jobs[i]->err, sizeof(jobs[i]->err), "could not start request");
        }
    }
    for (int i = 0; i < 3; i++) {
        if (started[i]) pthread_join(threads[i], NULL);
    }

    if (run_agy && !job_agy.ok && job_agy.status >= 400) {
        fallback_agy(&job_agy);
    }

    time_t now = time(NULL);
    Row rows[MAX_ROWS];
    int nrows = 0;
    int all_ok = 1;

    static const struct {
        const char *name;
        void (*parse)(const char *, time_t, Row *, int *);
    } providers[] = {{"claude", parse_claude}, {"codex", parse_codex}, {"agy", parse_agy}};
    int present[] = {has_claude, has_codex, has_agy};
    for (int i = 0; i < 3; i++) {
        if (!present[i]) continue;
        int before = nrows;
        if (jobs[i]->ok) providers[i].parse(jobs[i]->body, now, rows, &nrows);
        if (before != nrows) continue;

        const char *err = !requested[i] && i != 2 ? "no usable access token"
                        : jobs[i]->ok ? "response contained no supported quota windows"
                        : jobs[i]->err;
        fprintf(stderr, "error: %s: %s\n", providers[i].name, err);
        all_ok = 0;
    }

    free(job_claude.body);
    free(job_codex.body);
    free(job_agy.body);
    SSL_CTX_free(g_ssl_ctx);

    if (nrows == 0) return 1;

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

    int printed[MAX_ROWS] = {0};
    int any_printed = 0;
    for (int pass = 0; pass < 3; pass++) {
        for (int i = 0; i < nrows; i++) {
            const char *window = rows[i].window;
            int order = strcmp(window, "5h") == 0 ? 0 : strcmp(window, "Weekly") == 0 ? 2 : 1;
            if (printed[i] || order != pass) continue;
            if (any_printed) putchar('\n');
            printf("%s%s%s\n", bold, window, rst);
            any_printed = 1;
            for (int j = i; j < nrows; j++) {
                if (strcmp(rows[j].window, window) != 0) continue;
                printed[j] = 1;
                const char *bar_col = "";
                if (color) {
                    bar_col = (rows[j].left_pct >= 50) ? "\033[38;2;96;165;250m"
                            : (rows[j].left_pct >= 20) ? "\033[38;2;251;191;36m"
                            : "\033[38;2;248;113;113m";
                }
                char bar[128];
                make_bar(rows[j].left_pct, color, bar_col, bar, sizeof(bar));
                printf("%-*s  %s  %*s  %*s  %-*s\n",
                       w[0], rows[j].tool,
                       bar,
                       w[1], rows[j].left,
                       w[2], rows[j].time_left,
                       w[3], rows[j].resets);
            }
        }
    }
    return all_ok ? 0 : 1;
}
