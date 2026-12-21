/* SPDX-License-Identifier: MIT */
#include "xxdebug_internal.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Bounded, read-only expressions. Parsing an inactive branch still validates
 * its syntax but never requests registers or memory from the backend. */
typedef struct {
    const char *p, *bad;
    xxdebug *debugger;
    uint64_t tid;
    xxdebug_x86_regs regs;
    int have_regs;
    char *error;
    const char *context;
} condition;

static void spaces(condition *c)
{
    while (isspace((unsigned char)*c->p)) ++c->p;
}

static uint64_t fail(condition *c, const char *at)
{
    if (!c->bad) c->bad = at;
    return 0;
}

static int read_regs(condition *c)
{
    if (!c->have_regs) {
        if (xxdebug_get_regs(c->debugger, c->tid, &c->regs) != XXDEBUG_OK) {
            snprintf(c->error, 128, "%s: cannot read x86 registers", c->context);
            return 0;
        }
        c->have_regs = 1;
    }
    return 1;
}

static uint64_t reg_value(condition *c, const char *name, const char *at, int active)
{
    static const char *const names[][16] = {
        {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"},
        {"eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"},
        {"ax","cx","dx","bx","sp","bp","si","di","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"},
        {"al","cl","dl","bl","spl","bpl","sil","dil","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"}
    };
    static const uint64_t masks[] = {UINT64_MAX, UINT32_MAX, UINT16_MAX, UINT8_MAX};
    if (active && !read_regs(c)) return fail(c, at);
    for (unsigned w = 0; w < 4; ++w)
        for (unsigned i = 0; i < 16; ++i)
            if (!strcmp(name, names[w][i])) {
                if (active && c->regs.mode != XXDEBUG_MODE_X86_64 && (!w || i >= 8 || (w == 3 && i >= 4))) {
                    snprintf(c->error, 128, "%s: register %s is unavailable", c->context, name);
                    return fail(c, at);
                }
                return c->regs.gpr[i] & masks[w];
            }
    if (!strcmp(name, "rip") || !strcmp(name, "pc")) return c->regs.pc;
    if (!strcmp(name, "eip")) return c->regs.ip & UINT32_MAX;
    if (!strcmp(name, "ip")) return c->regs.ip & UINT16_MAX;
    if (!strcmp(name, "rflags") || !strcmp(name, "eflags") || !strcmp(name, "flags")) return c->regs.flags;
    if (strlen(name) == 2 && name[1] == 'h') {
        const char *high = "acdb";
        const char *index = strchr(high, name[0]);
        if (index) return (c->regs.gpr[index - high] >> 8) & 255;
    }
    return fail(c, at);
}

static uint64_t expression(condition *c, unsigned min, unsigned depth, int active);

static uint64_t operand(condition *c, unsigned depth, int active)
{
    spaces(c);
    const char *at = c->p;
    if (strchr("!~-+", *at) && *at) {
        ++c->p;
        uint64_t n = expression(c, 11, depth + 1, active);
        return *at == '!' ? !n : *at == '~' ? ~n : *at == '-' ? 0 - n : n;
    }
    if (*at == '(') {
        ++c->p;
        uint64_t n = expression(c, 1, depth + 1, active);
        spaces(c);
        if (*c->p != ')') return fail(c, c->p);
        ++c->p;
        return n;
    }
    if (isdigit((unsigned char)*at)) {
        unsigned base = 10;
        if (*at == '0' && (at[1] == 'x' || at[1] == 'X')) { base = 16; c->p += 2; }
        const char *digits = c->p;
        uint64_t n = 0;
        while (isxdigit((unsigned char)*c->p)) {
            int ch = tolower((unsigned char)*c->p);
            unsigned digit = (unsigned)(ch <= '9' ? ch - '0' : ch - 'a' + 10);
            if (digit >= base || n > (UINT64_MAX - digit) / base) return fail(c, c->p);
            n = n * base + digit;
            ++c->p;
        }
        return c->p == digits ? fail(c, digits) : n;
    }
    char name[16] = {0};
    unsigned len = 0, width = 0;
    while (isalnum((unsigned char)*c->p)) {
        if (len >= sizeof(name) - 1) return fail(c, at);
        name[len++] = (char)tolower((unsigned char)*c->p++);
    }
    if (len) {
        if (!strcmp(name, "byte") || !strcmp(name, "mem8")) width = 1;
        else if (!strcmp(name, "word") || !strcmp(name, "mem16")) width = 2;
        else if (!strcmp(name, "dword") || !strcmp(name, "mem32")) width = 4;
        else if (!strcmp(name, "qword") || !strcmp(name, "mem64")) width = 8;
        else return reg_value(c, name, at, active);
        spaces(c);
    }
    if (*c->p != '[') return fail(c, c->p);
    ++c->p;
    uint64_t address = expression(c, 1, depth + 1, active);
    spaces(c);
    if (*c->p != ']') return fail(c, c->p);
    ++c->p;
    if (!active || c->bad) return 0;
    if (!width) {
        if (!read_regs(c)) return fail(c, at);
        width = c->regs.mode == XXDEBUG_MODE_X86_64 ? 8 : c->regs.mode == XXDEBUG_MODE_X86_32 ? 4 : 2;
    }
    unsigned char bytes[8];
    size_t done = 0;
    if (address > UINT64_MAX - (width - 1) || xxdebug_read_memory(c->debugger, address, bytes, width, &done) != XXDEBUG_OK || done != width) {
        snprintf(c->error, 128, "%s: cannot read %u byte(s) at 0x%" PRIX64, c->context, width, address);
        return fail(c, at);
    }
    uint64_t n = 0;
    while (width) n = (n << 8) | bytes[--width];
    return n;
}

static uint64_t expression(condition *c, unsigned min, unsigned depth, int active)
{
    static const struct { const char *text; unsigned priority; } ops[] = {
        {"||",1},{"&&",2},{"==",6},{"!=",6},{"<=",7},{">=",7},{"<<",8},{">>",8},
        {"|",3},{"^",4},{"&",5},{"<",7},{">",7},{"+",9},{"-",9},{"*",10},{"/",10},{"%",10}
    };
    if (depth > 32) return fail(c, c->p);
    uint64_t left = operand(c, depth, active);
    while (!c->bad) {
        spaces(c);
        const char *op = c->p;
        size_t i = 0;
        while (i < sizeof(ops)/sizeof(*ops) && strncmp(op, ops[i].text, strlen(ops[i].text))) ++i;
        if (i == sizeof(ops)/sizeof(*ops) || ops[i].priority < min) break;
        c->p += strlen(ops[i].text);
        int evaluate = active && !((i == 0 && left) || (i == 1 && !left));
        uint64_t right = expression(c, ops[i].priority + 1, depth + 1, evaluate);
        if (c->bad) return 0;
        if (!active) continue;
        if (((*op == '/' || *op == '%') && !right) || ((i == 6 || i == 7) && right >= 64)) {
            snprintf(c->error, 128, "%s: invalid divisor or shift", c->context);
            return fail(c, op);
        }
        switch (i) {
            case 0: left = left || right; break;
            case 1: left = left && right; break;
            case 2: left = left == right; break;
            case 3: left = left != right; break;
            case 4: left = left <= right; break;
            case 5: left = left >= right; break;
            case 6: left <<= right; break;
            case 7: left >>= right; break;
            case 8: left |= right; break;
            case 9: left ^= right; break;
            case 10: left &= right; break;
            case 11: left = left < right; break;
            case 12: left = left > right; break;
            case 13: left += right; break;
            case 14: left -= right; break;
            case 15: left *= right; break;
            case 16: left /= right; break;
            case 17: left %= right; break;
        }
    }
    return left;
}

xxdebug_status xxdebug_validate_condition(const char *text, size_t *offset)
{
    if (!text) return XXDEBUG_E_INVALID_ARGUMENT;
    condition c = {0};
    c.p = text;
    if (strlen(text) >= XXDEBUG_CONDITION_SIZE) c.bad = text + XXDEBUG_CONDITION_SIZE - 1;
    else {
        spaces(&c);
        if (*c.p) expression(&c, 1, 0, 0);
        if (!c.bad && *c.p) c.bad = c.p;
    }
    if (offset) *offset = (size_t)((c.bad ? c.bad : c.p) - text);
    return c.bad ? XXDEBUG_E_INVALID_ARGUMENT : XXDEBUG_OK;
}

/* Reuse the condition parser, including its register snapshot and inactive
 * (syntax-only) mode. The template is never a printf format string. */
int xxdebug_format_log(xxdebug *debugger, uint64_t tid, const char *text, char *line, char error[128], size_t *offset)
{
    condition c = {0};
    c.p = text;
    c.debugger = debugger;
    c.tid = tid;
    c.error = error;
    c.context = "Log";
    size_t used = 0;
    while (*c.p && !c.bad) {
        char ch = *c.p++;
        if ((ch == '{' || ch == '}') && *c.p == ch) ++c.p;
        else if (ch == '}') { fail(&c, c.p - 1); break; }
        else if (ch == '{') {
            uint64_t value = expression(&c, 1, 0, debugger != NULL);
            if (c.bad) break;
            int hex = !strncmp(c.p, ":x", 2);
            if (hex) c.p += 2;
            if (*c.p != '}') { fail(&c, c.p); break; }
            ++c.p;
            if (line) {
                int n = snprintf(line + used, XXDEBUG_LOG_LINE_SIZE - used, hex ? "0x%" PRIX64 : "%" PRIu64, value);
                if (n < 0 || (size_t)n >= XXDEBUG_LOG_LINE_SIZE - used) {
                    strcpy(error, "Breakpoint log message too long");
                    return 0;
                }
                used += (size_t)n;
            }
            continue;
        }
        if (line) line[used++] = ch;
    }
    if (offset) *offset = (size_t)((c.bad ? c.bad : c.p) - text);
    if (line) line[used] = 0;
    return !c.bad;
}

xxdebug_status xxdebug_validate_log_template(const char *text, size_t *offset)
{
    if (!text || strlen(text) >= XXDEBUG_LOG_TEMPLATE_SIZE) {
        if (offset) *offset = XXDEBUG_LOG_TEMPLATE_SIZE - 1;
        return XXDEBUG_E_INVALID_ARGUMENT;
    }
    return xxdebug_format_log(NULL, 0, text, NULL, NULL, offset) ? XXDEBUG_OK : XXDEBUG_E_INVALID_ARGUMENT;
}

int xxdebug_condition_matches(xxdebug *debugger, uint64_t tid, const char *text, char error[128])
{
    condition c = {0};
    c.p = text;
    c.debugger = debugger;
    c.tid = tid;
    c.error = error;
    c.context = "Condition";
    spaces(&c);
    if (!*c.p) return 1;
    uint64_t result = expression(&c, 1, 0, 1);
    return c.bad ? -1 : result != 0;
}
