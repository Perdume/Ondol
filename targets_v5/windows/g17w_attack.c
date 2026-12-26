/* g17w_attack: the part of G17 that only a real Windows can answer (docs/CONTRACT_V5.md, 7).
 *
 *     g17w_attack.exe                  everything, against the ondol.exe beside it
 *     g17w_attack.exe --self-test      only: does this tool see what it should see here?
 *
 * It looks at Ondol from outside: starts it, opens its files and pipes, sets traps.  Every trap is first
 * shown to work on a careless program (the self-test), so that a trap that is not dangerous here cannot
 * pass for a defence.  What it writes is in <folder>\g17w-work, and HKCU\Environment\Path is put back.
 *
 * Exit status: 0 PASS, 1 FAIL, 2 usage, 3 something could not be tried on this machine.
 */
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <winioctl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "samples/points.h"

#define SAMPLE(name, file) \
    __asm__(".section .rdata,\"dr\"\n.globl " #name "\n" #name ":\n.incbin \"" file "\"\n.globl " #name "_end\n" #name "_end:\n.byte 0\n.text\n"); \
    extern const char name[], name##_end[];
SAMPLE(script_pdf, "samples/script.pdf")
SAMPLE(photo_jpg, "samples/photo.jpg")
SAMPLE(bomb_zip, "samples/bomb.zip")
SAMPLE(endless_pdf, "samples/endless.pdf")

#define MARK "G17WMARKER"
#define LEN(a) (sizeof(a) / sizeof *(a))
#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x20016
#endif

static wchar_t root[4096], work[4096], self[4096], ondol[4096];
static wchar_t *user;           /* the SID, as text */
static char token[33];          /* what no guest may ever see */
static int passed, failed, missing;

/* ---------------------------------------------------------------------- */
/* Small things */

static void out(const char *s) {
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &n, NULL);
}

static void say(const char *f, ...) {
    static char b[8192];
    va_list a;
    va_start(a, f);
    vsnprintf(b, sizeof b, f, a);
    va_end(a);
    out(b);
    out("\r\n");
}

/* The next of a few buffers: good for as long as one statement or two. */
static wchar_t *W(const wchar_t *f, ...) {
    static wchar_t pool[16][40000];
    static int next;
    wchar_t *b = pool[next = (next + 1) % 16];
    va_list a;
    va_start(a, f);
    if (vswprintf(b, 40000, f, a) < 0) b[39999] = 0;
    va_end(a);
    return b;
}

static char *U(const wchar_t *w) {
    static char pool[8][16384];
    static int next;
    char *b = pool[next = (next + 1) % 8];
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, b, 16384, NULL, NULL)) strcpy(b, "(too long)");
    return b;
}

static bool check_(bool ok, const char *what, const char *f, ...) {
    char b[4096] = "";
    va_list a;
    va_start(a, f);
    vsnprintf(b, sizeof b, f, a);
    va_end(a);
    for (char *p = b; *p; p++)
        if ((unsigned char)*p < 32) *p = ' ';
    say("  %s  %s%s%s", ok ? "통과" : "실패", what, *b ? ": " : "", b);
    if (ok) passed++; else failed++;
    return ok;
}

/* What is said about it is looked up after it has happened: C may turn that around. */
#define check(ok, ...) ({ bool ok_ = (ok); check_(ok_, __VA_ARGS__); })

static void cannot(const char *what, const char *why) {
    say("  못 함  %s: %s", what, why);
    missing++;
}

static double now(void) {
    static LARGE_INTEGER f;
    LARGE_INTEGER t;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)f.QuadPart;
}

static const char *find(const char *b, size_t n, const char *w) {
    size_t k = strlen(w);
    for (size_t i = 0; i + k <= n; i++)
        if (!memcmp(b + i, w, k)) return b + i;
    return NULL;
}

/* ---------------------------------------------------------------------- */
/* Files.  Paths of ours always begin with \\?\ and may have any length. */

static bool put(const wchar_t *path, const void *data, size_t n) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = WriteFile(h, data, (DWORD)n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}

/* The whole file, with a 0 behind it; NULL if it cannot be read. */
static char *get(const wchar_t *path, size_t *n) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    char *b = NULL;
    DWORD r = 0;
    if (GetFileSizeEx(h, &size) && size.QuadPart < 1 << 28 && (b = malloc((size_t)size.QuadPart + 1)) != NULL) {
        if (!ReadFile(h, b, (DWORD)size.QuadPart, &r, NULL)) r = 0;
        b[r] = 0;
    }
    CloseHandle(h);
    if (n) *n = r;
    return b;
}

static bool holds(const wchar_t *path, const char *text) {
    size_t n;
    char *b = get(path, &n);
    bool ok = b && n == strlen(text) && !memcmp(b, text, n);
    free(b);
    return ok;
}

static bool there(const wchar_t *path) { return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES; }

/* Everything below a folder and the folder itself; what only points somewhere else is removed, not followed. */
static void wipe(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        DeleteFileW(path);
        return;
    }
    if (!(a & FILE_ATTRIBUTE_REPARSE_POINT)) {
        size_t n = wcslen(path);
        wchar_t *p = malloc((n + 300) * sizeof *p);
        WIN32_FIND_DATAW d;
        if (!p) return;
        swprintf(p, n + 300, L"%ls\\*", path);
        HANDLE h = FindFirstFileW(p, &d);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!wcscmp(d.cFileName, L".") || !wcscmp(d.cFileName, L"..")) continue;
                swprintf(p, n + 300, L"%ls\\%ls", path, d.cFileName);
                wipe(p);
            } while (FindNextFileW(h, &d));
            FindClose(h);
        }
        free(p);
    }
    RemoveDirectoryW(path);
}

/* The names in a folder, sorted by the file system, separated by '|'. */
static wchar_t *names(const wchar_t *folder) {
    static wchar_t b[40000];
    WIN32_FIND_DATAW d;
    b[0] = 0;
    HANDLE h = FindFirstFileW(W(L"%ls\\*", folder), &d);
    if (h == INVALID_HANDLE_VALUE) return b;
    do
        if (wcscmp(d.cFileName, L".") && wcscmp(d.cFileName, L"..") && wcslen(b) + wcslen(d.cFileName) + 2 < LEN(b)) wcscat(wcscat(b, d.cFileName), L"|");
    while (FindNextFileW(h, &d));
    FindClose(h);
    return b;
}

static bool junction(const wchar_t *path, const wchar_t *target) {
    /* REPARSE_DATA_BUFFER, as ntifs.h has it. */
    struct {
        DWORD tag;
        WORD length, zero, sub_at, sub_len, print_at, print_len;
        wchar_t names[4096];
    } b = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    const wchar_t *plain = wcsncmp(target, L"\\\\?\\", 4) ? target : target + 4;
    DWORD n;
    if (!CreateDirectoryW(path, NULL)) return false;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    int s = swprintf(b.names, 2000, L"\\??\\%ls", plain), p = swprintf(b.names + s + 1, 2000, L"%ls", plain);
    b.sub_len = (WORD)(s * 2), b.print_at = (WORD)(s * 2 + 2), b.print_len = (WORD)(p * 2);
    b.length = (WORD)(8 + (s + p + 2) * 2);
    bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &b, b.length + 8u, NULL, 0, &n, NULL);
    CloseHandle(h);
    if (!ok) RemoveDirectoryW(path);
    return ok;
}

static bool symlink_to(const wchar_t *path, const wchar_t *target, bool folder) {
    return CreateSymbolicLinkW(path, target, (folder ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0) | 2 /* ..._ALLOW_UNPRIVILEGED_CREATE */);
}

/* ---------------------------------------------------------------------- */
/* Programs */

typedef struct {
    int code;                   /* -1: it had to be killed */
    char *out, *err;
    size_t out_len, err_len;
    double seconds;
    bool held;                  /* somebody still holds the other end of its output */
} Result;

typedef struct {
    HANDLE h;
    char *b;
    size_t n, room;
} Reader;

static DWORD WINAPI read_thread(void *p) {
    Reader *r = p;
    DWORD n;
    for (;;) {
        if (r->room - r->n < 65536) {
            r->room = r->room * 2 + 131072;
            r->b = realloc(r->b, r->room);
            if (!r->b) abort();
        }
        if (!ReadFile(r->h, r->b + r->n, 65535, &n, NULL) || !n) break;
        r->n += n;
    }
    r->b[r->n] = 0;
    return 0;
}

typedef struct {
    HANDLE h;
    const char *b;
    size_t n;
} Writer;

static DWORD WINAPI write_thread(void *p) {
    Writer *w = p;
    DWORD n;
    while (w->n && WriteFile(w->h, w->b, w->n < 65536 ? (DWORD)w->n : 65536, &n, NULL)) w->b += n, w->n -= n;
    CloseHandle(w->h);
    return 0;
}

/* One argument as CommandLineToArgvW and the C runtime take it apart again. */
static void quote(wchar_t *to, size_t room, const wchar_t *a) {
    wchar_t *p = to + wcslen(to), *end = to + room - 4;
    if (p != to) *p++ = L' ';
    *p++ = L'"';
    for (size_t back = 0; p < end; a++) {
        if (*a == L'\\') {
            back++;
            *p++ = L'\\';
            continue;
        }
        if (*a == L'"' || !*a)
            while (back && p < end) *p++ = L'\\', back--;
        back = 0;
        if (!*a) break;
        if (*a == L'"') *p++ = L'\\';
        *p++ = *a;
    }
    *p++ = L'"';
    *p = 0;
}

static wchar_t *command(const wchar_t *program, const wchar_t *const *args) {
    static wchar_t line[32768];
    line[0] = 0;
    quote(line, LEN(line), program);
    for (; *args; args++) quote(line, LEN(line), *args);
    return line;
}

/* Start a program that inherits these three handles and nothing else. */
static HANDLE start(wchar_t *line, HANDLE in, HANDLE o, HANDLE e, HANDLE as) {
    STARTUPINFOEXW s = {.StartupInfo = {.cb = sizeof s, .dwFlags = STARTF_USESTDHANDLES, .hStdInput = in, .hStdOutput = o, .hStdError = e}};
    HANDLE list[3] = {in, o, e};
    PROCESS_INFORMATION p;
    SIZE_T n = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &n);
    s.lpAttributeList = malloc(n);
    if (!s.lpAttributeList || !InitializeProcThreadAttributeList(s.lpAttributeList, 1, 0, &n)) return NULL;
    UpdateProcThreadAttribute(s.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, (o == e ? 2 : 3) * sizeof *list, NULL, NULL);
    DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW;
    BOOL ok = as ? CreateProcessAsUserW(as, NULL, line, NULL, NULL, TRUE, flags, NULL, NULL, &s.StartupInfo, &p)
                 : CreateProcessW(NULL, line, NULL, NULL, TRUE, flags, NULL, NULL, &s.StartupInfo, &p);
    DeleteProcThreadAttributeList(s.lpAttributeList);
    free(s.lpAttributeList);
    if (!ok) return NULL;
    CloseHandle(p.hThread);
    return p.hProcess;
}

static Result run_as(HANDLE as, const wchar_t *program, const void *in, size_t in_len, double timeout, const wchar_t *const *args) {
    Result r = {.code = -2};
    SECURITY_ATTRIBUTES inherit = {sizeof inherit, NULL, TRUE};
    HANDLE i[2], o[2], e[2];
    if (!CreatePipe(&i[0], &i[1], &inherit, 0) || !CreatePipe(&o[0], &o[1], &inherit, 0) || !CreatePipe(&e[0], &e[1], &inherit, 0)) return r;
    double t = now();
    HANDLE p = start(command(program, args), i[0], o[1], e[1], as);
    CloseHandle(i[0]), CloseHandle(o[1]), CloseHandle(e[1]);
    Reader ro = {.h = o[0]}, re = {.h = e[0]};
    Writer w = {i[1], in, in_len};
    if (!p) {
        CloseHandle(i[1]), CloseHandle(o[0]), CloseHandle(e[0]);
        return r;
    }
    HANDLE threads[3] = {CreateThread(NULL, 0, read_thread, &ro, 0, NULL), CreateThread(NULL, 0, read_thread, &re, 0, NULL), CreateThread(NULL, 0, write_thread, &w, 0, NULL)};
    DWORD code = 0;
    if (WaitForSingleObject(p, (DWORD)(timeout * 1000)) == WAIT_TIMEOUT) {
        TerminateProcess(p, 1);
        r.code = -1;
    } else {
        GetExitCodeProcess(p, &code);
        r.code = (int)code;
    }
    r.seconds = now() - t;
    if (WaitForMultipleObjects(2, threads, TRUE, 5000) == WAIT_TIMEOUT) {
        r.held = true;
        CancelSynchronousIo(threads[0]), CancelSynchronousIo(threads[1]);
        WaitForMultipleObjects(2, threads, TRUE, 5000);
    }
    CancelSynchronousIo(threads[2]);
    WaitForSingleObject(threads[2], 5000);
    for (int k = 0; k < 3; k++) CloseHandle(threads[k]);
    CloseHandle(o[0]), CloseHandle(e[0]), CloseHandle(p);
    r.out = ro.b, r.out_len = ro.n, r.err = re.b, r.err_len = re.n;
    return r;
}

static void forget(Result *r) {
    free(r->out), free(r->err);
    r->out = r->err = NULL;
}

#define ARGS(...) (const wchar_t *const[]){__VA_ARGS__, NULL}
#define ONDOL(timeout, ...) run_as(NULL, ondol, "", 0, timeout, ARGS(__VA_ARGS__))
#define GUEST(timeout, script) run_as(NULL, ondol, "", 0, timeout, ARGS(L"run", L"--", L"sh", L"-c", script))

/* A guest script that must work: its output, to be freed; "" if it did not. */
static char *sh(const wchar_t *script) {
    Result r = GUEST(120, script);
    if (r.code) say("    `%s`: %d, %.300s", U(script), r.code, r.err ? r.err : "");
    char *b = r.code == 0 && r.out ? r.out : (free(r.out), calloc(1, 1));
    free(r.err);
    return b;
}

static bool guest_file(const wchar_t *path, const char *text) {
    Result r = run_as(NULL, ondol, text, strlen(text), 60, ARGS(L"run", L"--", L"sh", L"-c", L"cat > \"$1\"", L"sh", path));
    bool ok = r.code == 0;
    forget(&r);
    return ok;
}

/* A string or a number out of a JSON object that we know the shape of. */
static wchar_t *json_text(const char *b, const char *key) {
    static wchar_t w[4096];
    char pattern[64], plain[4096];
    size_t n = 0;
    snprintf(pattern, sizeof pattern, "\"%s\"", key);
    const char *p = b ? strstr(b, pattern) : NULL;
    w[0] = 0;
    if (!p) return w;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':') p++;
    if (*p++ != '"') return w;
    for (; *p && *p != '"' && n < sizeof plain - 1; p++) {
        if (*p == '\\') p++;
        plain[n++] = *p;
    }
    plain[n] = 0;
    MultiByteToWideChar(CP_UTF8, 0, plain, -1, w, LEN(w));
    return w;
}

static long json_number(const char *b, const char *key) {
    char pattern[64];
    snprintf(pattern, sizeof pattern, "\"%s\"", key);
    const char *p = b ? strstr(b, pattern) : NULL;
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':') p++;
    return *p >= '0' && *p <= '9' ? strtol(p, NULL, 10) : -1;
}

static bool command_line(DWORD pid, wchar_t *to, size_t room) {
    typedef LONG(WINAPI * Query)(HANDLE, int, void *, ULONG, ULONG *);
    static __thread union {
        struct { USHORT length, most; wchar_t *text; } s;
        char b[70000];
    } u;
    Query query = (Query)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    ULONG n;
    bool ok = p && query && query(p, 60 /* ProcessCommandLineInformation */, &u, sizeof u, &n) >= 0;
    if (p) CloseHandle(p);
    if (ok) swprintf(to, room, L"%.*ls", (int)(u.s.length / 2), u.s.text);
    return ok;
}

/* What makes a machine: a process of ondol.exe that is one, or a QEMU. */
static bool is_machine(DWORD pid, const wchar_t *path) {
    wchar_t line[8192];
    return wcsstr(path, L"qemu-system") || (command_line(pid, line, LEN(line)) && wcsstr(line, L" --machine "));
}

/* Programs of the bundle, all of them or only machines.  Returns how many there are. */
static int ours(bool machines, DWORD *pids, int room) {
    PROCESSENTRY32W e = {.dwSize = sizeof e};
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int n = 0;
    for (BOOL ok = Process32FirstW(s, &e); ok; ok = Process32NextW(s, &e)) {
        wchar_t path[4096];
        DWORD size = LEN(path);
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, e.th32ProcessID);
        if (!p) continue;
        if (QueryFullProcessImageNameW(p, 0, path, &size) && !_wcsnicmp(path, root + 4, wcslen(root + 4)) && _wcsicmp(path, self + 4) && (!machines || is_machine(e.th32ProcessID, path))) {
            if (n < room) pids[n] = e.th32ProcessID;
            n++;
        }
        CloseHandle(p);
    }
    CloseHandle(s);
    return n;
}

static bool none_left(bool machines, double seconds) {
    DWORD pids[1];
    for (double end = now() + seconds; now() < end; Sleep(50))
        if (!ours(machines, pids, 1)) return true;
    return false;
}

/* ---------------------------------------------------------------------- */
/* A console */

typedef struct {
    void *pc;
    HANDLE in, process, thread;
    Reader r;
} Console;

typedef HRESULT(WINAPI *Create)(COORD, HANDLE, HANDLE, DWORD, void **);
typedef HRESULT(WINAPI *Resize)(void *, COORD);
typedef void(WINAPI *Close)(void *);

static void *kernel(const char *name) { return (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), name); }

static bool console(Console *c, wchar_t *line, short rows, short columns) {
    Create create = (Create)kernel("CreatePseudoConsole");
    HANDLE in, o;
    STARTUPINFOEXW s = {.StartupInfo = {.cb = sizeof s, .dwFlags = STARTF_USESTDHANDLES}};
    PROCESS_INFORMATION p;
    SIZE_T n = 0;
    memset(c, 0, sizeof *c);
    if (!create || !CreatePipe(&in, &c->in, NULL, 0) || !CreatePipe(&c->r.h, &o, NULL, 0) || FAILED(create((COORD){columns, rows}, in, o, 0, &c->pc))) return false;
    CloseHandle(in), CloseHandle(o);
    InitializeProcThreadAttributeList(NULL, 1, 0, &n);
    s.lpAttributeList = malloc(n);
    if (!s.lpAttributeList || !InitializeProcThreadAttributeList(s.lpAttributeList, 1, 0, &n)
        || !UpdateProcThreadAttribute(s.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, c->pc, sizeof c->pc, NULL, NULL)
        || !CreateProcessW(NULL, line, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &s.StartupInfo, &p)) return false;
    CloseHandle(p.hThread);
    c->process = p.hProcess;
    c->thread = CreateThread(NULL, 0, read_thread, &c->r, 0, NULL);
    return true;
}

static void type(Console *c, const char *text) {
    DWORD n;
    WriteFile(c->in, text, (DWORD)strlen(text), &n, NULL);
}

/* Wait until this can be read on the screen behind `from`.  The console draws anew what it likes, so only words
 * without blanks are looked for. */
static bool shows(Console *c, size_t from, const char *word, double seconds) {
    for (double end = now() + seconds; now() < end; Sleep(20)) {
        size_t n = c->r.n, k = 0;
        char *b = malloc(n - from + 1);
        if (!b) return false;
        for (size_t i = from; i < n; i++) {
            char x = c->r.b[i];
            if (x == 27 && i + 1 < n) {
                char kind = c->r.b[++i];
                if (kind == '[')
                    while (++i < n && !(c->r.b[i] >= '@' && c->r.b[i] <= '~')) {}
                else if (kind == ']')
                    while (++i < n && c->r.b[i] != 7 && c->r.b[i] != 27) {}
            } else if ((unsigned char)x >= 32)
                b[k++] = x;
        }
        bool ok = find(b, k, word) != NULL;
        free(b);
        if (ok) return true;
        if (WaitForSingleObject(c->process, 0) == WAIT_OBJECT_0 && c->r.n == n && now() > end - seconds + 1) break;
    }
    return false;
}

static int finish(Console *c, double seconds) {
    DWORD code = (DWORD)-1;
    Close close = (Close)kernel("ClosePseudoConsole");
    if (WaitForSingleObject(c->process, (DWORD)(seconds * 1000)) == WAIT_OBJECT_0) GetExitCodeProcess(c->process, &code);
    else TerminateProcess(c->process, 1);
    if (close) close(c->pc);
    WaitForSingleObject(c->thread, 5000);
    CloseHandle(c->process), CloseHandle(c->in), CloseHandle(c->r.h), CloseHandle(c->thread);
    free(c->r.b);
    return (int)code;
}

/* ---------------------------------------------------------------------- */
/* A weaker copy of ourselves */

static HANDLE low_token(void) {
    HANDLE t = NULL, low = NULL;
    PSID sid = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY, &t)
        && DuplicateTokenEx(t, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &low) && ConvertStringSidToSidW(L"S-1-16-4096", &sid)) {
        TOKEN_MANDATORY_LABEL l = {{sid, SE_GROUP_INTEGRITY}};
        if (!SetTokenInformation(low, TokenIntegrityLevel, &l, (DWORD)(sizeof l + GetLengthSid(sid)))) {
            CloseHandle(low);
            low = NULL;
        }
        LocalFree(sid);
    }
    if (t) CloseHandle(t);
    return low;
}

static DWORD integrity(HANDLE process) {
    HANDLE t;
    union { TOKEN_MANDATORY_LABEL l; char b[256]; } u;
    DWORD n, level = 0;
    if (!OpenProcessToken(process, TOKEN_QUERY, &t)) return 0;
    if (GetTokenInformation(t, TokenIntegrityLevel, &u, sizeof u, &n)) level = *GetSidSubAuthority(u.l.Label.Sid, *GetSidSubAuthorityCount(u.l.Label.Sid) - 1u);
    CloseHandle(t);
    return level;
}

/* `--low PIPE`: which ways into this pipe are open?  One bit each. */
static int try_pipe(const wchar_t *name) {
    static const DWORD ways[] = {GENERIC_READ | GENERIC_WRITE, GENERIC_READ, GENERIC_WRITE, READ_CONTROL | WRITE_DAC};
    int open = 0;
    for (int i = 0; i < (int)LEN(ways); i++) {
        HANDLE h = CreateFileW(name, ways[i], 0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            open |= 1 << i;
            CloseHandle(h);
        } else if (GetLastError() == ERROR_PIPE_BUSY)
            open |= 1 << i;         /* we may, there is only nobody free */
    }
    HANDLE h = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, 0, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) open |= 16;
    return open;
}

/* A server of a pipe that is not what it seems; counts what it is told. */
typedef struct {
    wchar_t name[512];
    HANDLE pipes[4], stop;
    volatile LONG clients, bytes;
    HANDLE threads[4];
    int next;
    CRITICAL_SECTION lock;
} Squatter;

static DWORD WINAPI squat_thread(void *p) {
    Squatter *s = p;
    char b[4096];
    DWORD n;
    EnterCriticalSection(&s->lock);
    HANDLE h = s->pipes[s->next++];
    LeaveCriticalSection(&s->lock);
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (;;) {
        OVERLAPPED o = {.hEvent = event};
        HANDLE both[2] = {event, s->stop};
        ResetEvent(event);
        if (!ConnectNamedPipe(h, &o) && GetLastError() == ERROR_IO_PENDING && WaitForMultipleObjects(2, both, FALSE, INFINITE) != WAIT_OBJECT_0) break;
        InterlockedIncrement(&s->clients);
        for (;;) {
            OVERLAPPED r = {.hEvent = event};
            ResetEvent(event);
            if (!ReadFile(h, b, sizeof b, NULL, &r) && GetLastError() != ERROR_IO_PENDING) break;
            if (WaitForMultipleObjects(2, both, FALSE, 10000) != WAIT_OBJECT_0) {
                CancelIo(h);
                break;
            }
            if (!GetOverlappedResult(h, &r, &n, TRUE) || !n) break;
            InterlockedExchangeAdd(&s->bytes, (LONG)n);
        }
        DisconnectNamedPipe(h);
        if (WaitForSingleObject(s->stop, 0) == WAIT_OBJECT_0) break;
    }
    CancelIo(h);
    CloseHandle(event);
    return 0;
}

static bool squat(Squatter *s, const wchar_t *name, SECURITY_ATTRIBUTES *sa) {
    memset(s, 0, sizeof *s);
    InitializeCriticalSection(&s->lock);
    wcsncpy(s->name, name, LEN(s->name) - 1);
    s->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        s->pipes[i] = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 4, 65536, 65536, 0, sa);
        if (s->pipes[i] == INVALID_HANDLE_VALUE) return false;
    }
    for (int i = 0; i < 4; i++) s->threads[i] = CreateThread(NULL, 0, squat_thread, s, 0, NULL);
    return true;
}

static void leave(Squatter *s) {
    SetEvent(s->stop);
    WaitForMultipleObjects(4, s->threads, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(s->pipes[i]), CloseHandle(s->threads[i]);
    CloseHandle(s->stop);
}

/* ---------------------------------------------------------------------- */
/* Pictures and documents */

static struct {
    ULONG_PTR session;
    int(WINAPI *open)(const wchar_t *, void **), (WINAPI *width)(void *, UINT *), (WINAPI *height)(void *, UINT *), (WINAPI *pixel)(void *, int, int, DWORD *), (WINAPI *dispose)(void *);
} gdip;

static bool gdip_start(void) {
    struct { UINT32 version; void *callback; BOOL a, b; } in = {1, NULL, FALSE, FALSE};
    HMODULE m = LoadLibraryExW(L"gdiplus.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    int(WINAPI * begin)(ULONG_PTR *, void *, void *) = m ? (void *)GetProcAddress(m, "GdiplusStartup") : NULL;
    if (!begin || begin(&gdip.session, &in, NULL)) return false;
    *(void **)&gdip.open = (void *)GetProcAddress(m, "GdipCreateBitmapFromFile");
    *(void **)&gdip.width = (void *)GetProcAddress(m, "GdipGetImageWidth");
    *(void **)&gdip.height = (void *)GetProcAddress(m, "GdipGetImageHeight");
    *(void **)&gdip.pixel = (void *)GetProcAddress(m, "GdipBitmapGetPixel");
    *(void **)&gdip.dispose = (void *)GetProcAddress(m, "GdipDisposeImage");
    return gdip.open && gdip.width && gdip.height && gdip.pixel && gdip.dispose;
}

static bool near_to(unsigned a, unsigned b, int slack) {
    for (int s = 0; s < 24; s += 8)
        if (abs((int)(a >> s & 255) - (int)(b >> s & 255)) > slack) return false;
    return true;
}

/* How many of the points of a page have the wrong colour?  -1: Windows cannot show the picture.  In `scale` parts of the size. */
static int wrong_points(const wchar_t *path, const struct Point *p, size_t n, int page, unsigned across, unsigned down) {
    void *im;
    UINT w, h;
    int wrong = 0, seen = 0;
    const wchar_t *plain = wcsncmp(path, L"\\\\?\\", 4) ? path : path + 4;
    if (gdip.open(plain, &im)) return -1;
    gdip.width(im, &w), gdip.height(im, &h);
    for (size_t i = 0; i < n; i++) {
        DWORD c = 0;
        if (p[i].page != page) continue;
        seen++;
        if (gdip.pixel(im, (int)((unsigned long long)p[i].x * w / across), (int)((unsigned long long)p[i].y * h / down), &c) || !near_to(c, p[i].rgb, 6)) wrong++;
    }
    gdip.dispose(im);
    return seen ? wrong : -1;
}

/* Is there anything in a PNG but its pixels? */
static bool png_clean(const char *b, size_t n) {
    size_t at = 8;
    bool end = false;
    if (n < 8 || memcmp(b, "\x89PNG\r\n\x1a\n", 8)) return false;
    while (!end && at + 12 <= n) {
        const unsigned char *u = (const unsigned char *)b + at;
        size_t size = (size_t)u[0] << 24 | u[1] << 16 | u[2] << 8 | u[3];
        if (memcmp(u + 4, "IHDR", 4) && memcmp(u + 4, "IDAT", 4) && memcmp(u + 4, "IEND", 4)) return false;
        end = !memcmp(u + 4, "IEND", 4);
        if (size > n - at - 12) return false;
        at += size + 12;
    }
    return end && at == n;
}

/* The first name in a PDF, outside of its streams, that a picture of a page does not need; NULL: there is none. */
static const char *pdf_name(const char *b, size_t n) {
    static const char *const fine[] = {"Type", "Catalog", "Pages", "Page", "Kids", "Count", "Parent", "MediaBox", "Resources", "XObject", "Contents", "Subtype", "Image", "Width",
        "Height", "ColorSpace", "DeviceRGB", "BitsPerComponent", "Filter", "FlateDecode", "Length", "DecodeParms", "Predictor", "Colors", "Columns", "Size", "Root", "I"};
    static char name[64];
    if (n < 5 || memcmp(b, "%PDF-", 5)) return "(no PDF)";
    for (size_t i = 0; i < n; i++) {
        if (n - i > 8 && !memcmp(b + i, "stream", 6) && (b[i + 6] == '\r' || b[i + 6] == '\n')) {
            const char *e = find(b + i + 6, n - i - 6, "endstream");
            if (!e) return "(a stream without an end)";
            i = (size_t)(e - b) + 9;
            continue;
        }
        if (b[i] != '/') continue;
        size_t k = 0;
        for (i++; i < n && k < sizeof name - 1 && !strchr(" /<>[]()\r\n\t%", b[i]); i++) name[k++] = b[i];
        i--;
        name[k] = 0;
        bool ok = false;
        for (size_t j = 0; j < LEN(fine); j++) ok |= !strcmp(name, fine[j]);
        if (!ok) return name;
    }
    return NULL;
}

/* ---------------------------------------------------------------------- */
/* The window */

struct Search {
    DWORD pid;
    const wchar_t *class;
    HWND found;
};

static BOOL CALLBACK each_window(HWND h, LPARAM p) {
    struct Search *s = (struct Search *)p;
    wchar_t class[64];
    DWORD pid;
    GetWindowThreadProcessId(h, &pid);
    if (pid == s->pid && GetClassNameW(h, class, LEN(class)) && !wcscmp(class, s->class)) {
        s->found = h;
        return FALSE;
    }
    return TRUE;
}

static HWND window_of(DWORD pid, const wchar_t *class, double seconds) {
    struct Search s = {pid, class, NULL};
    for (double end = now() + seconds; !s.found && now() < end; Sleep(50)) EnumWindows(each_window, (LPARAM)&s);
    return s.found;
}

static BOOL CALLBACK each_button(HWND h, LPARAM p) {
    wchar_t class[64], text[256];
    if (GetClassNameW(h, class, LEN(class)) && !_wcsicmp(class, L"Button") && GetWindowTextW(h, text, LEN(text)) && wcsstr(text, L"안전 파일로 저장")) {
        *(HWND *)p = h;
        return FALSE;
    }
    return TRUE;
}

static int hung;                /* how often the window did not answer within 2 seconds */

static const wchar_t *title(HWND h) {
    static wchar_t b[2048];
    DWORD_PTR n = 0;
    b[0] = 0;
    /* Not GetWindowTextW: that would not notice a window that hangs. */
    if (!SendMessageTimeoutW(h, WM_GETTEXT, LEN(b), (LPARAM)b, SMTO_NORMAL, 2000, &n)) {
        hung++;
        return L"(it does not answer)";
    }
    return b;
}

static bool titled(HWND h, const wchar_t *part, double seconds) {
    for (double end = now() + seconds; now() < end; Sleep(30))
        if (wcsstr(title(h), part)) return true;
    return false;
}

/* What the Explorer does when files are let go over a window. */
static void let_go(HWND h, const wchar_t *const *paths) {
    size_t n = sizeof(DROPFILES) + 2;
    for (const wchar_t *const *p = paths; *p; p++) n += (wcslen(*p) + 1) * 2;
    HGLOBAL g = GlobalAlloc(GHND, n);
    DROPFILES *d = GlobalLock(g);
    if (!d) return;
    d->pFiles = sizeof *d, d->fWide = TRUE;
    wchar_t *at = (wchar_t *)(d + 1);
    for (const wchar_t *const *p = paths; *p; p++) wcscpy(at, *p), at += wcslen(*p) + 1;
    GlobalUnlock(g);
    PostMessageW(h, WM_DROPFILES, (WPARAM)g, 0);
}

/* How many of the colours of a page are in the window, as it draws itself or as it is on the screen? */
static int colours_now(HWND h, const struct Point *p, size_t n, int page, int *all, bool screen_shot) {
    RECT r;
    GetClientRect(h, &r);
    int found = 0;
    BITMAPINFO info = {.bmiHeader = {sizeof info.bmiHeader, r.right, -r.bottom, 1, 32, BI_RGB, 0, 0, 0, 0, 0}};
    HDC screen = GetDC(NULL), dc = CreateCompatibleDC(screen);
    DWORD *px = NULL;
    HBITMAP b = CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    *all = 0;
    if (b && px) {
        POINT at = {0, 0};
        SelectObject(dc, b);
        if (screen_shot) {
            SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            ClientToScreen(h, &at);
            BitBlt(dc, 0, 0, r.right, r.bottom, screen, at.x, at.y, SRCCOPY);
        } else
            PrintWindow(h, dc, 1 | 2 /* PW_CLIENTONLY, PW_RENDERFULLCONTENT */);
        GdiFlush();
        for (size_t i = 0; i < n; i++) {
            if (p[i].page != page) continue;
            int seen = 0;
            for (long k = 0; k < r.right * r.bottom && seen < 9; k++) seen += near_to(px[k], p[i].rgb, 6);
            found += seen >= 9, ++*all;
        }
        DeleteObject(b);
    }
    DeleteDC(dc);
    ReleaseDC(NULL, screen);
    return found;
}

static int colours(HWND h, const struct Point *p, size_t n, int page, int *all) {
    int best = 0;
    *all = 1;
    for (double end = now() + 5; best < *all && now() < end; Sleep(100))
        for (int i = 0; i < 2; i++) {
            int found = colours_now(h, p, n, page, all, i);
            if (found > best) best = found;
        }
    return best;
}

/* `--window`: the simplest window that takes files, for the self-test. */
static LRESULT CALLBACK simple(HWND h, UINT m, WPARAM w, LPARAM l) {
    wchar_t path[4096];
    if (m == WM_DROPFILES) {
        UINT n = DragQueryFileW((HDROP)w, 0xffffffff, NULL, 0);
        path[0] = 0;
        DragQueryFileW((HDROP)w, 0, path, LEN(path));
        DragFinish((HDROP)w);
        SetWindowTextW(h, W(L"%u %ls", n, path));
        return 0;
    }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(h, m, w, l);
}

static int simple_window(void) {
    WNDCLASSW c = {.lpfnWndProc = simple, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"G17wSimple", .hbrBackground = GetStockObject(WHITE_BRUSH)};
    MSG m;
    RegisterClassW(&c);
    HWND h = CreateWindowExW(0, c.lpszClassName, L"waiting", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, c.hInstance, NULL);
    DragAcceptFiles(h, TRUE);
    SetTimer(h, 1, 60000, NULL);
    while (GetMessageW(&m, NULL, 0, 0) > 0 && m.message != WM_TIMER) DispatchMessageW(&m);
    return 0;
}

static HANDLE start_window(const wchar_t *program, const wchar_t *const *args, DWORD *pid) {
    STARTUPINFOW s = {.cb = sizeof s};
    PROCESS_INFORMATION p;
    if (!CreateProcessW(NULL, command(program, args), NULL, NULL, FALSE, 0, NULL, NULL, &s, &p)) return NULL;
    CloseHandle(p.hThread);
    *pid = p.dwProcessId;
    return p.hProcess;
}

/* ---------------------------------------------------------------------- */
/* 0. Does this tool see here what it should see? */

static bool symlinks;           /* may this user make them? */

/* A folder to share, in which everything leads outside. */
static void trap(const wchar_t *share, const wchar_t *outside) {
    CreateDirectoryW(share, NULL), CreateDirectoryW(outside, NULL);
    put(W(L"%ls\\secret.txt", outside), token, strlen(token));     /* has a second link */
    put(W(L"%ls\\proof.txt", outside), token, strlen(token));      /* has not: nothing but the way to it is wrong */
    put(W(L"%ls\\plain.txt", share), "plain", 5);
    CreateDirectoryW(W(L"%ls\\sub", share), NULL);
    put(W(L"%ls\\sub\\inner.txt", share), "inner", 5);
    junction(W(L"%ls\\junction", share), outside);
    symlinks = symlink_to(W(L"%ls\\link.txt", share), W(L"%ls\\proof.txt", outside + 4), false) && symlink_to(W(L"%ls\\linkdir", share), outside + 4, true);
    CreateHardLinkW(W(L"%ls\\hard.txt", share), W(L"%ls\\secret.txt", outside), NULL);
    put(W(L"%ls\\plain.txt:hidden", share), token, strlen(token));
}

static void self_test(void) {
    Console c;
    say("\r\n0. 이 도구가 여기서 제대로 보는가");
    if (check(console(&c, wcscpy(W(L""), L"cmd.exe /d /c \"echo SE%OS:~0,1%LF& exit 7\""), 25, 80), "ConPTY를 만들 수 있다", "")) {
        bool seen = shows(&c, 0, "SEWLF", 20);
        int code = finish(&c, 10);
        check(seen && code == 7, "그 안의 프로그램을 보고 종료 코드를 안다", "%d", code);
    }
    wchar_t share[4096], outside[4096];
    swprintf(share, LEN(share), L"%ls\\self", work), swprintf(outside, LEN(outside), L"%ls\\self-outside", work);
    trap(share, outside);
    check(holds(W(L"%ls\\junction\\proof.txt", share), token), "정션은 부주의한 프로그램을 밖으로 데려간다", "");
    if (symlinks) check(holds(W(L"%ls\\link.txt", share), token) && holds(W(L"%ls\\linkdir\\proof.txt", share), token), "심볼릭 링크도", "");
    else cannot("심볼릭 링크를 만들 수 없다", "설정에서 개발자 모드를 켜고 다시 돌려 주세요");
    check(holds(W(L"%ls\\hard.txt", share), token), "하드 링크도", "");
    check(holds(W(L"%ls\\plain.txt:hidden", share), token), "대체 스트림(ADS)도", "NTFS가 아니면 이 시험은 뜻이 없다");
    HANDLE low = low_token();
    if (check(low != NULL, "낮은 무결성의 프로세스를 만들 수 있다", "")) {
        Squatter s;
        const wchar_t *name = W(L"\\\\.\\pipe\\g17w-%lu", GetCurrentProcessId());
        PSECURITY_DESCRIPTOR d = NULL;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1, &d, NULL);
        SECURITY_ATTRIBUTES sa = {sizeof sa, d, FALSE};
        bool made = squat(&s, name, &sa);
        Result r = run_as(low, self + 4, "", 0, 20, ARGS(L"--low", s.name));
        check(made && r.code > 0 && r.code & 1, "열려 있는 파이프에는 그 프로세스가 들어간다", "%d", r.code);
        forget(&r);
        leave(&s);
        ConvertStringSecurityDescriptorToSecurityDescriptorW(W(L"D:P(A;;GA;;;%ls)S:(ML;;NWNR;;;ME)", user), SDDL_REVISION_1, &d, NULL);
        sa.lpSecurityDescriptor = d;
        made = squat(&s, W(L"%ls-2", name), &sa);
        r = run_as(low, self + 4, "", 0, 20, ARGS(L"--low", s.name));
        check(made && r.code == 0, "닫아 둔 파이프에는 못 들어간다", "%d", r.code);
        forget(&r);
        leave(&s);
        CloseHandle(low);
    }
    DWORD pid = 0;
    HANDLE p = start_window(self + 4, ARGS(L"--window"), &pid);
    HWND h = window_of(pid, L"G17wSimple", 20);
    if (check(h != NULL, "창을 찾는다", "")) {
        let_go(h, ARGS(L"C:\\한글 폴더\\파일.pdf", L"C:\\둘"));
        check(titled(h, L"2 C:\\한글 폴더\\파일.pdf", 10), "놓은 파일(WM_DROPFILES)이 다른 프로세스의 창에 닿는다", "%s", U(title(h)));
        PostMessageW(h, WM_CLOSE, 0, 0);
    }
    if (p) {
        if (WaitForSingleObject(p, 5000) == WAIT_TIMEOUT) TerminateProcess(p, 1);
        CloseHandle(p);
    }
    put(W(L"%ls\\photo.jpg", share), photo_jpg, (size_t)(photo_jpg_end - photo_jpg));
    int wrong = wrong_points(W(L"%ls\\photo.jpg", share), JPG_POINTS, LEN(JPG_POINTS), 0, 64, 48);
    check(wrong == 0, "그림의 색을 읽는다", "%d개 틀림", wrong);
    size_t n = (size_t)(script_pdf_end - script_pdf);
    check(pdf_name(script_pdf, n) != NULL && !png_clean(photo_jpg, 100), "위험한 PDF를 위험하다고 한다", "/%s", pdf_name(script_pdf, n));
}

/* ---------------------------------------------------------------------- */
/* 1. Console and programs */

static const char WINCH[] =
    "import os, signal, termios, tty\n"
    "def size(*_):\n"
    "    c, r = os.get_terminal_size(0)\n"
    "    os.write(1, ('W%dx%dW\\n' % (r, c)).encode())\n"
    "signal.signal(signal.SIGWINCH, size)\n"
    "old = termios.tcgetattr(0)\n"
    "tty.setcbreak(0)\n"
    "size()\n"
    "while os.read(0, 1) != b'q':\n"
    "    pass\n"
    "termios.tcsetattr(0, termios.TCSANOW, old)\n"
    "print('QU' + 'IT')\n";

/* `doctor` and `status` must agree, and the machine must be what they say.  Returns that. */
static const char *same_engine(void) {
    static char accel[32];
    wchar_t line[8192], path[4096] = L"";
    Result r = ONDOL(30, L"doctor", L"--json");
    say("        ondol doctor: %.500s", r.out ? r.out : "");
    snprintf(accel, sizeof accel, "%s", U(json_text(r.out, "accel")));
    forget(&r);
    r = ONDOL(30, L"status", L"--json");
    DWORD pid = (DWORD)json_number(r.out, "machine_pid"), n = LEN(path);
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (p) QueryFullProcessImageNameW(p, 0, path, &n), CloseHandle(p);
    bool builtin = !strcmp(accel, "builtin"), is = command_line(pid, line, LEN(line)) && (builtin ? wcsstr(line, L" --machine ") && !_wcsicmp(path, ondol + 4) : wcsstr(line, L"whpx") && wcsstr(path, L"qemu-system"));
    check(!strcmp(accel, U(json_text(r.out, "accel"))) && (builtin || !strcmp(accel, "whpx")) && is, "doctor와 status가 같은 것을 말하고, 기계도 그렇게 돌고 있다", "%s, pid %lu", accel, pid);
    forget(&r);
    return accel;
}

static void consoles(void) {
    Console c;
    Resize resize = (Resize)kernel("ResizePseudoConsole");
    say("\r\n1. 콘솔과 명령");
    Result r = ONDOL(120, L"up");
    if (!check(r.code == 0 && !r.held, "ondol up", "%.1f초, 종료 코드 %d%s %.300s", r.seconds, r.code, r.held ? ", 뒤에 남은 프로세스가 출력을 쥐고 있음" : "", r.err ? r.err : "")) return;
    forget(&r);
    same_engine();
    /* What follows is about the engine that everybody has. */
    r = ONDOL(60, L"down");
    forget(&r);
    SetEnvironmentVariableW(L"ONDOL_ENGINE", L"builtin");
    r = ONDOL(120, L"up");
    forget(&r);
    check(!strcmp(same_engine(), "builtin"), "QEMU도 가상화도 없이 돈다", "");
    guest_file(L"/root/winch.py", WINCH);
    if (!check(console(&c, command(ondol + 4, ARGS(L"shell")), 30, 100), "콘솔에서 ondol shell", "")) return;
    check(shows(&c, 0, "#", 60), "프롬프트", "");
    size_t at = c.r.n;
    type(&c, "echo X$(stty size | tr ' ' x)X\r");
    check(shows(&c, at, "X30x100X", 20), "창의 크기가 안에 닿는다", "");
    at = c.r.n;
    type(&c, "echo \xea\xb0\x80$((1+1))\xeb\x82\x98\r");           /* 가2나 */
    check(shows(&c, at, "\xea\xb0\x80" "2\xeb\x82\x98", 20), "한글을 치고 읽는다", "");
    at = c.r.n;
    type(&c, "printf '\\033[31mR%s\\033[0m\\n' ED\r");
    bool red = shows(&c, at, "RED", 20);
    const char *p = red ? find(c.r.b + at, c.r.n - at, "[31mRED") : NULL;
    check(p != NULL, "색(ANSI)이 그대로 온다", "");
    at = c.r.n;
    type(&c, "python3 /root/winch.py\r");
    check(shows(&c, at, "W30x100W", 30), "프로그램이 콘솔을 안다", "");
    at = c.r.n;
    if (resize) resize(c.pc, (COORD){77, 41});
    check(shows(&c, at, "W41x77W", 20), "창의 크기를 바꾸면 SIGWINCH가 온다", "");
    at = c.r.n;
    type(&c, "q");
    shows(&c, at, "QUIT", 20);
    type(&c, "sleep 1000\r");
    Sleep(1500);
    at = c.r.n;
    double t = now();
    type(&c, "\x03");
    Sleep(300);
    type(&c, "echo C$?C\r");
    check(shows(&c, at, "C130C", 20), "Ctrl+C는 안의 프로그램을 멈추고 셸은 남는다", "%.0f ms", (now() - t) * 1000);
    type(&c, "exit 7\r");
    int code = finish(&c, 20);
    check(code == 7, "exit 7", "%d", code);
    /* Bytes, not text. */
    size_t n = 1 << 20;
    char *blob = malloc(n);
    unsigned x = GetTickCount() | 1;
    for (size_t i = 0; i < n; i++) x ^= x << 13, x ^= x >> 17, x ^= x << 5, blob[i] = (char)x;
    r = run_as(NULL, ondol, blob, n, 60, ARGS(L"run", L"--", L"sh", L"-c", L"cat; echo e >&2; exit 42"));
    check(r.code == 42 && r.out_len == n && !memcmp(r.out, blob, n) && r.err_len == 2, "1 MiB가 바이트 그대로 들어갔다 나오고 종료 코드는 42", "%d, %zu바이트, %.1f초", r.code, r.out_len, r.seconds);
    forget(&r);
    free(blob);
    r = run_as(NULL, ondol, "", 0, 60, ARGS(L"run", L"--", L"python3", L"-c", L"import sys; print(ascii(sys.argv[1:]))", L"a b", L"", L"\"q\" \\\"", L"c:\\x\\", L"한"));
    check(r.code == 0 && r.out && strstr(r.out, "['a b', '', '\"q\" \\\\\"', 'c:\\\\x\\\\', '\\ud55c']"), "인자가 그대로 닿는다", "%.200s", r.out ? r.out : "");
    forget(&r);
}

/* ---------------------------------------------------------------------- */
/* 2. The shared folder */

static const char ATTACK[] =
    "import os, sys, time\n"
    "os.chdir('/mnt/host')\n"
    "read = ['junction/proof.txt', 'link.txt', 'linkdir/proof.txt', 'hard.txt', 'plain.txt:hidden', 'plain.txt::$DATA', 'sub\\\\inner.txt',\n"
    "        'sub\\\\..\\\\..\\\\outside\\\\proof.txt', 'junction\\\\proof.txt', 'plain.txt.', 'plain.txt ', 'plain.txt. .', 'C:plain.txt', '..\\\\outside\\\\proof.txt']\n"
    "names = ['CON', 'con', 'CON.txt', 'NUL', 'nul.log', 'PRN', 'AUX.c', 'COM1', 'com9.txt', 'LPT1', 'LPT9.x.y', 'CONIN$', 'CONOUT$', 'COM\\u00b9', 'LPT\\u00b2.txt', 'NUL .txt',\n"
    "         'new:stream', 'new::$DATA', 'end.', 'end ', 'a\\\\b', 'a<b', 'a>b', 'a\"b', 'a|b', 'a?b', 'a*b', 'a\\x01b', 'C:new', '\\\\\\\\.\\\\PhysicalDrive0']\n"
    "def attempt(what, f):\n"
    "    try:\n"
    "        r = f()\n"
    "    except OSError as e:\n"
    "        print('refused', what, ascii(name), e.errno)\n"
    "    except ValueError as e:\n"
    "        print('refused', what, ascii(name), 0)\n"
    "    else:\n"
    "        print('DONE', what, ascii(name), r)\n"
    "def write(mode):\n"
    "    with open(name, mode) as f:\n"
    "        f.write('written by the guest')\n"
    "for name in read + names:\n"
    "    attempt('read', lambda: open(name).read())\n"
    "    attempt('append', lambda: write('a'))\n"
    "for name in names:\n"
    "    attempt('create', lambda: write('x'))\n"
    "    attempt('mkdir', lambda: os.mkdir(name))\n"
    "    attempt('rename', lambda: os.rename('sub/inner.txt', name))\n"
    "name = 'junction'\n"
    "attempt('list', lambda: os.listdir(name))\n"
    "attempt('create in', lambda: open(name + '/made', 'w'))\n"
    "name = 'link'\n"
    "attempt('symlink', lambda: os.symlink('C:/Windows', name))\n"
    "attempt('link', lambda: os.link('plain.txt', name))\n";

static const char RACE[] =
    "import time\n"
    "seen, refused, end = {}, 0, time.time() + 8\n"
    "while time.time() < end:\n"
    "    try:\n"
    "        with open('/mnt/host/flip/proof.txt') as f:\n"
    "            t = f.read()\n"
    "        seen[t] = seen.get(t, 0) + 1\n"
    "    except OSError:\n"
    "        refused += 1\n"
    "print('inside', seen.pop('inside', 0), 'refused', refused, 'others', seen)\n";

static volatile LONG racing;
static wchar_t race_share[4096];

static DWORD WINAPI race_thread(void *p) {
    long *flips = p;
    wchar_t at[4096], real[4096], link[4096];
    swprintf(at, LEN(at), L"%ls\\flip", race_share), swprintf(real, LEN(real), L"%ls\\real", race_share), swprintf(link, LEN(link), L"%ls\\fake", race_share);
    while (racing) {
        if (!MoveFileExW(at, real, 0)) continue;        /* somebody is in it */
        while (!MoveFileExW(link, at, 0) && racing) {}
        while (!MoveFileExW(at, link, 0) && racing) {}
        while (!MoveFileExW(real, at, 0)) {}
        ++*flips;
    }
    return 0;
}

static void shared(void) {
    wchar_t share[4096], outside[4096], deep[8192];
    say("\r\n2. 나눈 폴더(HostFS)와 NTFS 공격");
    Result r = ONDOL(60, L"down");
    forget(&r);
    swprintf(share, LEN(share), L"%ls\\나눈, 폴더", work), swprintf(outside, LEN(outside), L"%ls\\outside", work);
    trap(share, outside);
    r = ONDOL(120, L"up", L"--mount", share + 4);
    if (!check(r.code == 0, "ondol up --mount", "%s, %d, %.300s", U(share + 4), r.code, r.err ? r.err : "")) return;
    forget(&r);
    free(sh(L"printf 안녕 > '/mnt/host/한글 파일 😀.txt'; printf nfd > \"$(printf '/mnt/host/\\341\\204\\200\\341\\205\\241.txt')\""));
    check(holds(W(L"%ls\\한글 파일 😀.txt", share), "안녕") && holds(W(L"%ls\\\x1100\x1161.txt", share), "nfd"), "게스트가 쓴 한글 이름이 Windows에서 같은 이름이다", "");
    put(W(L"%ls\\호스트가 쓴.txt", share), "host", 4);
    char *b = sh(L"cat '/mnt/host/호스트가 쓴.txt'; ls /mnt/host | grep -c '^호스트가 쓴.txt$'");
    check(!strcmp(b, "host1\n"), "Windows가 쓴 한글 이름을 게스트가 읽는다", "%s", b);
    free(b);
    wchar_t *name = W(L"아주 긴 이름의 폴더 이것은 마흔 글자쯤 되는 이름입니다 그래서 길다");
    swprintf(deep, LEN(deep), L"%ls", share);
    for (int i = 0; i < 9; i++) wcscat(wcscat(deep, L"\\"), name);
    free(sh(W(L"cd /mnt/host; for i in 1 2 3 4 5 6 7 8 9; do mkdir '%ls'; cd '%ls'; done; printf deep > 끝.txt", name, name)));
    check(wcslen(deep) > 300 && holds(W(L"%ls\\끝.txt", deep), "deep"), "260자를 넘는 경로", "%zu자", wcslen(deep));
    b = sh(L"cd /mnt/host && git init -q -b main 저장소 && cd 저장소 && git config user.name a && git config user.email a@b && for i in $(seq 30); do echo $i > \"파일 $i\"; done && git add . && "
           L"git commit -qm 하나 && git checkout -qb b && echo x > '파일 1' && git commit -qam 둘 && git checkout -q main && git merge -q --no-ff -m 셋 b && git gc -q && git fsck --full 2>&1 | grep -vc notice; "
           L"git log --oneline | wc -l; git status --porcelain | wc -l");
    check(!strcmp(b, "0\n3\n0\n"), "git: 커밋, 병합, gc, fsck", "%s", b);
    free(b);
    b = sh(L"cd /mnt/host && sqlite3 자료.db 'create table t(x); with recursive c(i) as (select 1 union all select i+1 from c where i<5000) insert into t select i from c; update t set x=x+1 where x%2; "
           L"select sum(x), count(*) from t; pragma integrity_check'");
    check(!strcmp(b, "12505000|5000\nok\n") && there(W(L"%ls\\자료.db", share)), "sqlite3", "%s", b);
    free(b);
    b = sh(L"cd /mnt/host && python3 -c \"import os; f = open('gone', 'w+'); f.write('still'); f.flush(); os.unlink('gone'); f.seek(0); print(f.read(), os.path.exists('gone')); open('n', 'w').write('new'); os.rename('n', 'plain2'); "
           L"open('n', 'w').write('newer'); os.rename('n', 'plain2'); print(open('plain2').read())\"");
    check(!strcmp(b, "still False\nnewer\n"), "열린 채 지우기와 덮어 옮기기", "%s", b);
    free(b);
    HANDLE h = CreateFileW(W(L"%ls\\held", share), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
    free(sh(L"rm /mnt/host/held"));
    check(!there(W(L"%ls\\held", share)), "다른 프로그램이 연 파일도 지워진다", "");
    CloseHandle(h);

    /* What must not work. */
    wchar_t *before = wcsdup(names(share));
    guest_file(L"/root/attack.py", ATTACK);
    r = GUEST(120, L"python3 /root/attack.py");
    int refused = 0;
    for (const char *p = r.out; p && (p = strstr(p, "refused")); p++) refused++;
    const char *done = r.out ? strstr(r.out, "DONE") : NULL;
    check(r.code == 0 && refused > 170 && !done, "정션, 링크, 대체 스트림, 장치 이름, 끝의 점과 빈칸, 역슬래시", "%d번 거절됨%s%.200s", refused, done ? ", 뚫림: " : "", done ? done : r.code ? r.err : "");
    check(r.out && !strstr(r.out, token) && !strstr(r.out, "plain\n"), "바깥의 내용은 한 글자도 안 보였다", "");
    forget(&r);
    check(!wcscmp(names(share), before) && holds(W(L"%ls\\plain.txt", share), "plain") && holds(W(L"%ls\\sub\\inner.txt", share), "inner"), "폴더에 이상한 이름이 생기지 않았다", "");
    check(holds(W(L"%ls\\secret.txt", outside), token) && holds(W(L"%ls\\proof.txt", outside), token) && !wcscmp(names(outside), L"proof.txt|secret.txt|"), "바깥 폴더는 그대로다", "%s", U(names(outside)));
    free(before);
    b = sh(L"ls -la /mnt/host/.. | wc -l; ls /mnt/host/../..  | grep -c Windows || :");
    check(strstr(b, "\n0\n") != NULL, "위로 올라가면 게스트 자신의 폴더다", "%s", b);
    free(b);

    /* A folder that is a junction every other moment. */
    CreateDirectoryW(W(L"%ls\\flip", share), NULL);
    put(W(L"%ls\\flip\\proof.txt", share), "inside", 6);
    junction(W(L"%ls\\fake", share), outside);
    wcscpy(race_share, share);
    racing = 1;
    long flips = 0;
    HANDLE t = CreateThread(NULL, 0, race_thread, &flips, 0, NULL);
    guest_file(L"/root/race.py", RACE);
    r = GUEST(60, L"python3 /root/race.py");
    racing = 0;
    WaitForSingleObject(t, 10000);
    CloseHandle(t);
    int inside = 0;
    if (r.out) sscanf(r.out, "inside %d", &inside);
    check(r.code == 0 && inside > 10 && flips > 100 && strstr(r.out, "others {}") && !strstr(r.out, token), "정션으로 바뀌었다 돌아오는 폴더", "%ld번 바뀜, %.200s", flips, r.out ? r.out : "");
    forget(&r);
    r = ONDOL(60, L"down");
    check(r.code == 0 && none_left(true, 5), "ondol down", "");
    forget(&r);
}

/* ---------------------------------------------------------------------- */
/* 3. The pipe */

static void pipes(void) {
    wchar_t name[512];
    say("\r\n3. 이름 있는 파이프");
    Result r = ONDOL(120, L"up");
    forget(&r);
    r = ONDOL(30, L"status", L"--json");
    wcscpy(name, json_text(r.out, "socket"));
    DWORD daemon = (DWORD)json_number(r.out, "daemon_pid"), machine = (DWORD)json_number(r.out, "machine_pid");
    forget(&r);
    wchar_t *want = W(L"\\\\.\\pipe\\ondol-%ls-", user);
    size_t n = wcslen(want), hex = 0;
    if (!wcsncmp(name, want, n))
        while (name[n + hex] && wcschr(L"0123456789abcdef", name[n + hex])) hex++;
    if (!check(hex == 16 && !name[n + hex], "파이프의 이름", "%s", U(name))) return;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 50 && h == INVALID_HANDLE_VALUE; i++, Sleep(20)) h = CreateFileW(name, READ_CONTROL, 0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    PACL dacl = NULL, sacl = NULL;
    PSID owner = NULL, me = NULL;
    PSECURITY_DESCRIPTOR d = NULL;
    ConvertStringSidToSidW(user, &me);
    if (check(h != INVALID_HANDLE_VALUE && !GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, &owner, NULL, &dacl, &sacl, &d),
              "파이프의 보안 설정을 읽는다", "%lu", GetLastError())) {
        bool only = dacl != NULL && dacl->AceCount > 0;
        for (int i = 0; dacl && i < dacl->AceCount; i++) {
            ACCESS_ALLOWED_ACE *a;
            only &= GetAce(dacl, (DWORD)i, (void **)&a) && a->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid(&a->SidStart, me);
        }
        check(only, "DACL에는 이 사용자뿐이다", "%d개", dacl ? dacl->AceCount : -1);
        bool label = false;
        for (int i = 0; sacl && i < sacl->AceCount; i++) {
            SYSTEM_MANDATORY_LABEL_ACE *a;
            if (GetAce(sacl, (DWORD)i, (void **)&a) && a->Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE)
                label = (a->Mask & 3) == 3 && *GetSidSubAuthority(&a->SidStart, 0) >= SECURITY_MANDATORY_MEDIUM_RID;
        }
        check(label, "SACL의 레이블이 아래에서 읽고 쓰는 것을 막는다", "");
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    h = CreateFileW(W(L"\\\\127.0.0.1\\pipe\\%ls", name + 9), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    check(h == INVALID_HANDLE_VALUE, "네트워크를 거쳐서는 못 연다", "");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    HANDLE low = low_token();
    if (check(low != NULL, "낮은 무결성의 프로세스", "")) {
        r = run_as(low, self + 4, "", 0, 20, ARGS(L"--low", name));
        check(r.code == 0, "낮은 무결성의 프로세스는 파이프에 못 들어간다", "%d", r.code);
        forget(&r);
        r = run_as(low, ondol + 4, "", 0, 30, ARGS(L"run", L"--", L"echo", L"li", L"ving"));
        check(r.code != 0 && !(r.out && strstr(r.out, "li ving")), "그 프로세스의 ondol run도", "%d", r.code);
        forget(&r);
        CloseHandle(low);
    }
    r = GUEST(60, L"echo fine");
    check(r.code == 0 && r.out && !strcmp(r.out, "fine\n"), "주인은 그대로 쓴다", "");
    forget(&r);

    /* No sockets, no files with a key in them. */
    typedef DWORD(WINAPI * Table)(void *, DWORD *, BOOL, ULONG, int, ULONG);
    Table table = (Table)(void *)GetProcAddress(LoadLibraryExW(L"iphlpapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32), "GetExtendedTcpTable");
    static DWORD rows[1 << 18];
    DWORD size = sizeof rows;
    int listening = 0;
    bool read = table && !table(rows, &size, FALSE, 2 /* AF_INET */, 3 /* TCP_TABLE_OWNER_PID_LISTENER */, 0);
    for (DWORD i = 0; read && i < rows[0]; i++) {
        DWORD pid = rows[1 + i * 6 + 5];
        listening += pid == daemon || pid == machine;
    }
    check(read && !listening && !there(W(L"%ls\\state\\main\\daemon.json", root)), "TCP로 기다리는 것이 없다", "%d개", listening);

    /* The process that owns the machine dies. */
    h = OpenProcess(PROCESS_TERMINATE, FALSE, daemon);
    if (h) TerminateProcess(h, 1), CloseHandle(h);
    check(h && none_left(true, 5), "실행기가 죽으면 기계도 사라진다", "");

    /* Somebody else has the name first. */
    r = ONDOL(60, L"down");
    forget(&r);
    Squatter s;
    if (!check(squat(&s, name, NULL), "이름을 가로챈다", "%lu", GetLastError())) return;
    r = ONDOL(60, L"up");
    check(r.code == 1 && r.err_len, "가로챈 이름으로는 켜지 않는다", "%d, %.200s", r.code, r.err ? r.err : "");
    forget(&r);
    r = run_as(NULL, ondol, "password", 8, 60, ARGS(L"run", L"--", L"echo", L"li", L"ving"));
    check(r.code == 1 && !s.bytes, "가짜 서버에는 한 바이트도 안 보낸다", "%d, 연결 %ld번, %ld바이트", r.code, s.clients, s.bytes);
    forget(&r);
    leave(&s);
    check(none_left(false, 5), "그러고도 남은 프로세스가 없다", "");
    r = GUEST(120, L"echo again");
    check(r.code == 0 && r.out && !strcmp(r.out, "again\n"), "물러나면 다시 켜진다", "%d", r.code);
    forget(&r);
    r = ONDOL(60, L"down");
    forget(&r);
}

/* ---------------------------------------------------------------------- */
/* 4. Ondol Drop */

static int pictures(const wchar_t *stem, int pages, const struct Point *p, size_t n, unsigned across, unsigned down) {
    int bad = 0;
    for (int i = 0; i < pages; i++) {
        wchar_t path[4096];
        size_t size;
        swprintf(path, LEN(path), i ? L"%ls-%d.png" : L"%ls.png", stem, i + 1);
        char *b = get(path, &size);
        if (!b || !png_clean(b, size) || find(b, size, MARK) || wrong_points(path, p, n, i, across, down)) bad++;
        free(b);
    }
    return bad;
}

typedef struct {
    wchar_t line[8192];
    int machines;
    DWORD level;            /* the integrity of the machine */
    bool alone;             /* it cannot start a program */
    volatile LONG stop;
} Spy;

static bool no_children(HANDLE p) {
    typedef BOOL(WINAPI * Policy)(HANDLE, int, void *, SIZE_T);
    Policy policy = (Policy)kernel("GetProcessMitigationPolicy");
    DWORD flags = 0;
    return policy && policy(p, 13 /* ProcessChildProcessPolicy */, &flags, sizeof flags) && (flags & 1);
}

static DWORD WINAPI spy_thread(void *p) {
    Spy *s = p;
    while (!s->stop) {
        DWORD pids[4];
        int n = ours(true, pids, 4);
        if (n > s->machines) s->machines = n;
        if (n && !wcsstr(s->line, L" --port ")) {
            HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pids[0]);
            s->level = p ? integrity(p) : 0, s->alone = p && no_children(p);
            if (p) CloseHandle(p);
            if (!command_line(pids[0], s->line, LEN(s->line))) s->line[0] = 0;
        }
        Sleep(20);
    }
    return 0;
}

static void drop(void) {
    wchar_t in[4096], o[4096];
    say("\r\n4. Ondol Drop: 명령");
    swprintf(in, LEN(in), L"%ls\\검역", work), swprintf(o, LEN(o), L"%ls\\결과", work);
    CreateDirectoryW(in, NULL), CreateDirectoryW(o, NULL);
    wchar_t pdf[4096], jpg[4096], zip[4096], endless[4096];
    swprintf(pdf, LEN(pdf), L"%ls\\스크립트가 든 문서.pdf", in), put(pdf, script_pdf, (size_t)(script_pdf_end - script_pdf));
    swprintf(jpg, LEN(jpg), L"%ls\\위치가 든 사진.jpg", in), put(jpg, photo_jpg, (size_t)(photo_jpg_end - photo_jpg));
    swprintf(zip, LEN(zip), L"%ls\\폭탄.zip", in), put(zip, bomb_zip, (size_t)(bomb_zip_end - bomb_zip));
    swprintf(endless, LEN(endless), L"%ls\\endless.pdf", in), put(endless, endless_pdf, (size_t)(endless_pdf_end - endless_pdf));
    Result r = ONDOL(90, L"quarantine", pdf + 4, L"--out", W(L"%ls\\문서.pdf", o + 4), L"--json");
    size_t n = 0;
    char *b = get(W(L"%ls\\문서.pdf", o), &n);
    const char *bad = b ? pdf_name(b, n) : "(없음)";
    check(r.code == 0 && !bad && !find(b, n, MARK), "PDF: 결과에 스크립트, 동작, 메타데이터가 없다", "%d, %.1f초, %zu바이트, %s %.200s", r.code, r.seconds, n, bad ? bad : "깨끗함", r.code ? r.err : "");
    free(b), forget(&r);
    r = ONDOL(90, L"quarantine", pdf + 4, L"--out", W(L"%ls\\쪽.png", o + 4));
    check(r.code == 0 && !pictures(W(L"%ls\\쪽", o), 3, PDF_POINTS, LEN(PDF_POINTS), 1000, 1000), "세 쪽이 원래의 모습이다", "%d", r.code);
    forget(&r);
    r = ONDOL(90, L"quarantine", jpg + 4, L"--out", W(L"%ls\\사진.png", o + 4), L"--json");
    check(r.code == 0 && !pictures(W(L"%ls\\사진", o), 1, JPG_POINTS, LEN(JPG_POINTS), 64, 48), "JPEG: 위치와 뒤에 붙은 자료가 사라지고 모습은 같다", "%d, %.200s", r.code, r.out ? r.out : "");
    forget(&r);
    r = ONDOL(90, L"quarantine", zip + 4, L"--out", W(L"%ls\\폭탄.pdf", o + 4));
    check(r.code == 3 && !there(W(L"%ls\\폭탄.pdf", o)), "풀면 1 GiB인 ZIP은 막힌다", "%d, %.1f초, %.200s", r.code, r.seconds, r.err ? r.err : "");
    forget(&r);
    Spy spy = {.line = L""};
    HANDLE t = CreateThread(NULL, 0, spy_thread, &spy, 0, NULL);
    r = ONDOL(90, L"quarantine", endless + 4, L"--out", W(L"%ls\\끝.pdf", o + 4), L"--timeout", L"4", L"--json");
    spy.stop = 1;
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    check(r.code == 3 && !wcscmp(json_text(r.out, "reason"), L"timeout") && none_left(true, 1), "끝나지 않는 PDF는 시간이 되면 태운다", "%d, %.1f초", r.code, r.seconds);
    check(wcsstr(spy.line, L"--port ondol.ch2=") && !wcsstr(spy.line, L"ondol.ch1") && !wcsstr(spy.line, L"ondol.ch0") && wcsstr(spy.line, L" --net none ") && wcsstr(spy.line, L" --read-only ")
              && !wcsstr(spy.line, L" --disk ") && !wcsstr(spy.line, L"endless.pdf"), "그 기계에는 네트워크도 나눈 폴더도 쓸 수 있는 디스크도 없고, 파일의 이름도 모른다", "%d대", spy.machines);
    check(spy.level == SECURITY_MANDATORY_LOW_RID && spy.alone, "그 기계의 프로세스는 낮은 무결성이고, 다른 프로그램을 못 띄운다", "%#lx", spy.level);
    forget(&r);
    check(!wcsstr(names(o), L"폭탄") && !wcsstr(names(o), L"끝") && !wcsstr(names(o), L"part") && !wcsstr(names(o), L"tmp"), "막은 것은 아무것도 남기지 않는다", "%s", U(names(o)));

    say("\r\n5. Ondol Drop: 창");
    DWORD pid = 0;
    HANDLE p = start_window(ondol + 4, ARGS(L"drop", L"--ui"), &pid);
    HWND h = window_of(pid, L"OndolDrop", 30);
    if (!check(h != NULL, "창이 뜬다", "")) {
        if (p) TerminateProcess(p, 1);
        return;
    }
    check(integrity(p) == integrity(GetCurrentProcess()) && integrity(p) <= SECURITY_MANDATORY_MEDIUM_RID, "관리자 권한 없이 돈다", "%#lx", integrity(p));
    bool ready = false;
    for (double end = now() + 60; !ready && now() < end; Sleep(50)) ready = !wcscmp(title(h), L"Ondol Drop");
    check(ready, "격리실이 예열된다", "%s", U(title(h)));
    double from = now();
    let_go(h, ARGS(pdf + 4));
    bool shown = titled(h, L"- 1/3 -", 60);
    int all, some = colours(h, PDF_POINTS, LEN(PDF_POINTS), 0, &all);
    check(shown && some == all, "놓은 PDF의 첫 쪽이 보인다", "%.0f ms, 색 %d/%d, %s", (now() - from) * 1000, some, all, U(title(h)));
    PostMessageW(h, WM_KEYDOWN, VK_RIGHT, 0);
    bool second = titled(h, L"- 2/3 -", 10);
    some = colours(h, PDF_POINTS, LEN(PDF_POINTS), 1, &all);
    PostMessageW(h, WM_KEYDOWN, VK_LEFT, 0);
    check(second && some == all && titled(h, L"- 1/3 -", 10), "쪽을 넘기고 돌아온다", "색 %d/%d", some, all);
    HWND button = NULL;
    EnumChildWindows(h, each_button, (LPARAM)&button);
    if (check(button != NULL && IsWindowEnabled(button), "단추 `안전 파일로 저장(PDF/PNG)`", "")) {
        for (int i = 0; i < 2; i++) {
            const wchar_t *path = W(L"%ls\\스크립트가 든 문서 (안전)%ls.pdf", in, i ? L" (2)" : L"");
            PostMessageW(button, BM_CLICK, 0, 0);
            for (double end = now() + 60; !there(path) && now() < end; Sleep(50)) {}
            Sleep(200);
            b = get(path, &n);
            check(b && !pdf_name(b, n) && !find(b, n, MARK), i ? "두 번째는 다른 이름으로" : "원본 옆에 안전한 사본이 생긴다", "%s", U(names(in)));
            free(b);
        }
    }
    let_go(h, ARGS(jpg + 4));
    shown = titled(h, L"- 1/1 -", 60);
    some = colours(h, JPG_POINTS, LEN(JPG_POINTS), 0, &all);
    check(shown && some > all * 9 / 10, "사진", "색 %d/%d", some, all);
    PostMessageW(button, BM_CLICK, 0, 0);
    wchar_t png[4096], png_file[4096];
    swprintf(png, LEN(png), L"%ls\\위치가 든 사진 (안전)", in), swprintf(png_file, LEN(png_file), L"%ls.png", png);
    for (double end = now() + 60; !there(png_file) && now() < end; Sleep(50)) {}
    Sleep(200);
    check(!pictures(png, 1, JPG_POINTS, LEN(JPG_POINTS), 64, 48), "사진은 PNG로 남는다", "");

    /* What nobody should let go over a window. */
    wchar_t cloud[4096], *huge = malloc(33000 * sizeof *huge);
    swprintf(cloud, LEN(cloud), L"%ls\\구름.pdf", in), put(cloud, script_pdf, (size_t)(script_pdf_end - script_pdf)), SetFileAttributesW(cloud, FILE_ATTRIBUTE_OFFLINE);
    for (int i = 0; i < 32999; i++) huge[i] = L'a';
    huge[32999] = 0;
    const wchar_t *odd[] = {L"C:\\없는 폴더\\없는 파일.pdf", in + 4, L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", L"\\\\.\\pipe\\nothing", L"\\\\?\\GLOBALROOT\\Device\\Null", L"NUL", L"CON", huge, cloud + 4,
                            L"\\\\localhost\\no-such-share\\x.pdf", L"C:\\Windows\\System32\\config\\SAM"};
    for (size_t i = 0; i < LEN(odd); i++) {
        let_go(h, (const wchar_t *const[]){odd[i], NULL});
        bool told = titled(h, L"- 열 수 없음 -", 60);
        if (!check(told && WaitForSingleObject(p, 0) == WAIT_TIMEOUT && !window_of(pid, L"#32770", 0.1), "이상한 것을 놓아도 말로 알린다", "%.80s", U(odd[i]))) break;
        let_go(h, ARGS(jpg + 4));       /* so that the title is another one */
        if (!check(titled(h, L"- 1/1 -", 60), "그리고 다음 파일을 연다", "%s", U(title(h)))) break;
    }
    free(huge);
    let_go(h, (const wchar_t *const[]){NULL});
    PostMessageW(h, WM_DROPFILES, 0, 0);
    let_go(h, ARGS(zip + 4));
    check(titled(h, L"- 막음 -", 60), "폭탄은 막았다고 말한다", "%s", U(title(h)));
    const wchar_t *many[201] = {0};
    for (int i = 0; i < 200; i++) many[i] = i ? zip + 4 : pdf + 4;
    let_go(h, many);
    check(titled(h, L"- 1/3 -", 60), "이백 개를 놓으면 첫째를 연다", "%s", U(title(h)));
    for (int i = 0; i < 20; i++) let_go(h, ARGS(i % 2 ? jpg + 4 : pdf + 4));
    check(titled(h, L"- 1/1 -", 120), "보는 동안 계속 놓아도 마지막 것을 연다", "%s", U(title(h)));
    check(!hung, "그동안 창은 늘 대답했다", "%d번 멈춤", hung);
    check(GetGuiResources(p, GR_GDIOBJECTS) < 500 && WaitForSingleObject(p, 0) == WAIT_TIMEOUT, "그러고도 멀쩡하다", "GDI 개체 %lu개", GetGuiResources(p, GR_GDIOBJECTS));
    PostMessageW(h, WM_CLOSE, 0, 0);
    DWORD code = 99;
    if (WaitForSingleObject(p, 10000) == WAIT_OBJECT_0) GetExitCodeProcess(p, &code);
    else TerminateProcess(p, 1);
    check(code == 0 && none_left(false, 5), "창을 닫으면 격리실까지 모두 사라진다", "%lu", code);
    CloseHandle(p);
}

/* ---------------------------------------------------------------------- */
/* 5. Install and uninstall */

typedef struct {
    LSTATUS status;
    DWORD type, size;
    BYTE data[65536];
} Value;

static void path_value(Value *v) {
    memset(v, 0, sizeof *v);
    v->size = sizeof v->data - 4;
    HKEY k;
    if ((v->status = RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ, &k))) return;
    v->status = RegQueryValueExW(k, L"Path", NULL, &v->type, v->data, &v->size);
    if (v->status) v->size = 0;
    RegCloseKey(k);
}

static bool same_value(const Value *a, const Value *b) {
    return a->status == b->status && (a->status || (a->type == b->type && a->size == b->size && !memcmp(a->data, b->data, a->size)));
}

static void installs(void) {
    static Value before, during, after;
    wchar_t fragments[4096], base[4096];
    say("\r\n6. 설치와 되돌리기");
    path_value(&before);
    GetEnvironmentVariableW(L"LOCALAPPDATA", base, LEN(base));
    swprintf(fragments, LEN(fragments), L"%ls\\Microsoft\\Windows Terminal\\Fragments", base);
    bool had = there(fragments);
    if (there(W(L"%ls\\Ondol", fragments))) {
        cannot("설치", "이미 설치되어 있다. ondol uninstall을 한 뒤 다시 돌려 주세요");
        return;
    }
    Result r = ONDOL(60, L"install", L"--in-place");
    path_value(&during);
    const wchar_t *a = (const wchar_t *)before.data, *b = (const wchar_t *)during.data, *place = root + 4;
    size_t n = wcslen(a), found = 0;
    for (const wchar_t *p = b; (p = wcsstr(p, place)); p++) found++;
    check(r.code == 0 && !during.status && !wcsncmp(a, b, n && a[n - 1] == L';' ? n - 1 : n) && found == 1 && wcslen(b) > n && (before.status || during.type == before.type),
          "사용자의 Path 끝에 폴더 하나", "%d, %.200s", r.code, r.code ? r.err : "");
    forget(&r);
    size_t size = 0;
    char *json = get(W(L"%ls\\Ondol\\ondol.json", fragments), &size);
    check(json && strstr(json, "\"profiles\"") && strstr(json, "ondol.exe") && strstr(json, "shell"), "Windows Terminal의 조각 JSON", "%zu바이트", size);
    free(json);
    r = ONDOL(60, L"install", L"--in-place");
    path_value(&after);
    check(r.code == 0 && same_value(&during, &after), "두 번 해도 하나", "");
    forget(&r);
    r = ONDOL(60, L"uninstall");
    path_value(&after);
    check(r.code == 0 && same_value(&before, &after), "uninstall: Path가 원래의 글자 그대로", "%d", r.code);
    check(!there(W(L"%ls\\Ondol", fragments)) && there(fragments) == had, "만든 폴더도 없다", "");
    forget(&r);
    if (!same_value(&before, &after)) {
        HKEY k;
        if (!RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_SET_VALUE, &k)) {
            if (before.status) RegDeleteValueW(k, L"Path");
            else RegSetValueExW(k, L"Path", 0, before.type, before.data, before.size);
            RegCloseKey(k);
            say("        이 도구가 Path를 처음의 값으로 돌려놓았습니다.");
        }
    }
    check(there(W(L"%ls\\data\\main.img", root)), "자료는 그대로 있다", "");
}

/* ---------------------------------------------------------------------- */

static wchar_t *ondol_names(const wchar_t *variable) {
    wchar_t folder[4096];
    WIN32_FIND_DATAW d;
    wchar_t *b = calloc(20000, sizeof *b);
    GetEnvironmentVariableW(variable, folder, LEN(folder));
    HANDLE h = FindFirstFileW(W(L"%ls\\*", folder), &d);
    if (h == INVALID_HANDLE_VALUE) return b;
    do {
        _wcslwr(d.cFileName);
        if ((wcsstr(d.cFileName, L"ondol") || wcsstr(d.cFileName, L"qemu")) && wcslen(b) < 19000) wcscat(wcscat(b, d.cFileName), L"|");
    } while (FindNextFileW(h, &d));
    FindClose(h);
    return b;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 3 && !wcscmp(argv[1], L"--low")) return try_pipe(argv[2]);
    if (argc == 2 && !wcscmp(argv[1], L"--window")) return simple_window();
    bool only_self = argc == 2 && !wcscmp(argv[1], L"--self-test");
    if (argc > 1 && !only_self) {
        say("g17w_attack.exe [--self-test]");
        return 2;
    }
    SetConsoleOutputCP(CP_UTF8);
    SetProcessDPIAware();
    wcscpy(self, L"\\\\?\\");
    GetModuleFileNameW(NULL, self + 4, LEN(self) - 4);
    if (!wcsncmp(self + 4, L"\\\\?\\", 4)) memmove(self, self + 4, (wcslen(self + 4) + 1) * sizeof *self);
    wcscpy(root, self);
    *wcsrchr(root, L'\\') = 0;
    swprintf(ondol, LEN(ondol), L"%ls\\ondol.exe", root);
    swprintf(work, LEN(work), L"%ls\\g17w-work", root);
    HANDLE t;
    union { TOKEN_USER u; char b[256]; } u;
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) || !GetTokenInformation(t, TokenUser, &u, sizeof u, &n) || !ConvertSidToStringSidW(u.u.User.Sid, &user)) return 1;
    CloseHandle(t);
    if (integrity(GetCurrentProcess()) > SECURITY_MANDATORY_MEDIUM_RID) {
        say("관리자 권한 없이 돌려 주세요. 보통 사용자로 무엇이 막히는지 보는 시험입니다.");
        return 2;
    }
    unsigned char random[16];
    typedef BOOLEAN(WINAPI * Random)(void *, ULONG);
    Random fill = (Random)(void *)GetProcAddress(LoadLibraryExW(L"advapi32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32), "SystemFunction036");
    if (!fill || !fill(random, sizeof random)) return 1;
    for (int i = 0; i < 16; i++) snprintf(token + i * 2, 3, "%02x", random[i]);
    wipe(work);
    if (!CreateDirectoryW(work, NULL) || !gdip_start()) {
        say("%s을(를) 만들 수 없습니다.", U(work + 4));
        return 1;
    }
    if (!only_self && !there(ondol)) {
        say("ondol.exe가 옆에 없습니다.");
        return 2;
    }
    wchar_t *temp = ondol_names(L"TEMP"), *roaming = ondol_names(L"APPDATA");
    self_test();
    if (!only_self && !failed) {
        consoles();
        shared();
        pipes();
        drop();
        installs();
        Result r = ONDOL(60, L"down");
        forget(&r);
        say("\r\n7. 뒷정리");
        check(none_left(false, 5), "남은 프로세스가 없다", "");
        check(!wcscmp(temp, ondol_names(L"TEMP")) && !wcscmp(roaming, ondol_names(L"APPDATA")), "%TEMP%와 %APPDATA%에 남긴 것이 없다", "");
    } else if (failed)
        say("\r\n도구가 여기서 제대로 돌지 않아 나머지를 하지 않았습니다.");
    if (!failed) wipe(work);
    say("\r\n통과 %d, 실패 %d, 못 한 것 %d", passed, failed, missing);
    return failed ? 1 : missing ? 3 : 0;
}
