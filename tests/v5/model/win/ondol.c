/* A model of ondol.exe, to try g17w_attack.exe with wine (tests/v5/wine.sh).
 *
 * The machine is the one of the model for Linux in the same folder, which bridge.py calls.  Only what Windows itself
 * has to do is here: the pipe, the job, the registry, the window.  A copy of this program under the name of QEMU
 * stands for the process.  BROKEN is what is wrong with it now; tests/v5/sabotage.py knows the words.
 */
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef BROKEN
#define BROKEN ""
#endif

static wchar_t root[4096], self[4096], pipe_name[512];
static wchar_t *user;

static bool broken(const char *word) {
    char b[] = "," BROKEN ",", w[64];
    snprintf(w, sizeof w, ",%s,", word);
    return strstr(b, w) != NULL;
}

static wchar_t *W(const wchar_t *f, ...) {
    static wchar_t pool[16][8192];
    static int next;
    wchar_t *b = pool[next = (next + 1) % 16];
    va_list a;
    va_start(a, f);
    if (vswprintf(b, 8192, f, a) < 0) b[8191] = 0;
    va_end(a);
    return b;
}

static char *U(const wchar_t *w) {
    static char pool[8][16384];
    static int next;
    char *b = pool[next = (next + 1) % 8];
    WideCharToMultiByte(CP_UTF8, 0, w, -1, b, 16384, NULL, NULL);
    return b;
}

static void put(DWORD to, const char *b, size_t n) {
    DWORD w;
    while (n && WriteFile(GetStdHandle(to), b, (DWORD)n, &w, NULL)) b += w, n -= w;
}

static int complain(const wchar_t *text) {
    char *b = U(W(L"ondol: %ls\n", text));
    put(STD_ERROR_HANDLE, b, strlen(b));
    return 1;
}

static char *unix_path(const wchar_t *p) {
    char *(*__cdecl name)(const wchar_t *) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "wine_get_unix_file_name");
    wchar_t full[8192];
    if (!GetFullPathNameW(p, 8192, full, NULL) || !name) return "/nonexistent";
    char *r = name(full);
    return r ? r : "/nonexistent";
}

static char *load(const wchar_t *p, size_t *n) {
    FILE *f = _wfopen(p, L"rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    *n = (size_t)ftell(f);
    rewind(f);
    char *b = calloc(1, *n + 1);
    *n = fread(b, 1, *n, f);
    fclose(f);
    return b;
}

static void store(const wchar_t *p, const void *b, size_t n) {
    FILE *f = _wfopen(p, L"wb");
    if (f) fwrite(b, 1, n, f), fclose(f);
}

static wchar_t *scratch(void) {
    static wchar_t p[4096];
    static int n;
    CreateDirectoryW(W(L"%ls\\state", root), NULL), CreateDirectoryW(W(L"%ls\\state\\bridge", root), NULL);
    swprintf(p, 4096, L"%ls\\state\\bridge\\%lu-%d-%lu", root, GetCurrentProcessId(), n++, GetTickCount());
    CreateDirectoryW(p, NULL);
    return p;
}

static bool bridge(const wchar_t *what, const wchar_t *folder) {
    STARTUPINFOW s = {.cb = sizeof s};
    PROCESS_INFORMATION p;
    wchar_t *line = W(L"\"Z:\\usr\\bin\\env\" python3 \"%hs\" \"%hs\" %ls \"%hs\"", BRIDGE, U(W(L"%hs/ondol", unix_path(root))), what, unix_path(folder));
    return CreateProcessW(L"Z:\\usr\\bin\\env", line, NULL, NULL, FALSE, 0, NULL, NULL, &s, &p);
}

static int code_of(const wchar_t *folder, DWORD timeout) {
    size_t n;
    for (DWORD t = GetTickCount(); GetTickCount() - t < timeout; Sleep(10)) {
        char *b = load(W(L"%ls\\code", folder), &n);
        if (b) return atoi(b);
    }
    return 1;
}

/* `ondol` of Linux with these arguments (UTF-8, each ends with a 0). */
static int linux_ondol(const char *args, size_t args_len, const char *in, size_t in_len, bool show) {
    wchar_t *folder = scratch();
    size_t n;
    store(W(L"%ls\\args", folder), args, args_len), store(W(L"%ls\\in", folder), in, in_len);
    if (!bridge(L"run", folder)) return complain(L"bridge.py가 돌지 않습니다.");
    int code = code_of(folder, 300000);
    if (show) {
        char *b = load(W(L"%ls\\out", folder), &n);
        put(STD_OUTPUT_HANDLE, b, n);
        b = load(W(L"%ls\\err", folder), &n);
        put(STD_ERROR_HANDLE, b, n);
    }
    return code;
}

static size_t add(char *to, size_t at, const char *text) {
    strcpy(to + at, text);
    return at + strlen(text) + 1;
}

/* ---------------------------------------------------------------------- */

static const wchar_t *input = L"ondol";       /* what QEMU is told about the file: nothing */

static HANDLE machine(const wchar_t *channel) {
    wchar_t *exe = W(L"%ls\\runtime\\qemu\\qemu-system-x86_64.exe", root);
    STARTUPINFOW s = {.cb = sizeof s};
    PROCESS_INFORMATION p;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit = {.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE};
    CreateDirectoryW(W(L"%ls\\runtime", root), NULL), CreateDirectoryW(W(L"%ls\\runtime\\qemu", root), NULL);
    CopyFileW(self, exe, TRUE);
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (!broken("orphan") && !broken("noburn")) SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limit, sizeof limit);
    wchar_t *line = W(L"\"%ls\" -accel tcg,thread=multi -nic %ls -chardev pipe,id=c0 -device virtserialport,chardev=c0,name=ondol.%ls%ls -name \"%ls\"", exe,
                      broken("quarantinenet") ? L"user,model=virtio-net-pci" : L"none", channel, broken("quarantinemount") ? L" -device virtserialport,chardev=c1,name=ondol.ch1" : L"", input);
    if (!CreateProcessW(exe, line, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &s, &p)) return NULL;
    scratch();
    store(W(L"%ls\\state\\bridge\\line-%lu", root, p.dwProcessId), U(line), strlen(U(line)));
    AssignProcessToJobObject(job, p.hProcess);
    ResumeThread(p.hThread);
    return p.hProcess;
}

/* Connect with the daemon of this folder.  NULL: there is none; INVALID_HANDLE_VALUE: it is somebody else. */
static HANDLE talk(void) {
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 100 && h == INVALID_HANDLE_VALUE; i++) {
        h = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) return NULL;
        if (h == INVALID_HANDLE_VALUE) Sleep(20);
    }
    ULONG pid = 0;
    wchar_t path[4096] = L"";
    DWORD n = 4096;
    GetNamedPipeServerProcessId(h, &pid);
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (p) QueryFullProcessImageNameW(p, 0, path, &n);
    if (_wcsicmp(path, self) && !broken("anyserver")) return CloseHandle(h), INVALID_HANDLE_VALUE;
    return h;
}

static char *request(const char *what) {
    static char b[4096];
    DWORD n = 0;
    HANDLE h = talk();
    if (!h || h == INVALID_HANDLE_VALUE) return NULL;
    WriteFile(h, what, (DWORD)strlen(what), &n, NULL);
    if (!ReadFile(h, b, sizeof b - 1, &n, NULL)) n = 0;
    b[n] = 0;
    CloseHandle(h);
    return b;
}

static int daemon_main(const wchar_t *mount) {
    PSECURITY_DESCRIPTOR d = NULL;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, FALSE};
    char args[20000], b[4096], reply[4096];
    size_t n = add(args, 0, "down");
    linux_ondol(args, n, "", 0, false);
    n = add(args, 0, "up");
    if (mount) n = add(args, add(args, n, "--mount"), unix_path(mount));
    ConvertStringSecurityDescriptorToSecurityDescriptorW(broken("openpipe") ? L"D:P(A;;GA;;;WD)S:(ML;;NW;;;LW)" : W(L"D:P(A;;GA;;;%ls)S:(ML;;NWNR;;;ME)", user), SDDL_REVISION_1, &d, NULL);
    sa.lpSecurityDescriptor = d;
    HANDLE h = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX | (broken("anyserver") ? 0 : FILE_FLAG_FIRST_PIPE_INSTANCE), PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, &sa);
    if (h == INVALID_HANDLE_VALUE || linux_ondol(args, n, "", 0, false)) return 1;
    HANDLE qemu = machine(L"ch0");
    for (;;) {
        DWORD got = 0;
        if (!ConnectNamedPipe(h, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
        if (ReadFile(h, b, sizeof b, &got, NULL) && got) {
            snprintf(reply, sizeof reply, "{\"instance\": \"main\", \"state\": \"up\", \"qemu_pid\": %lu, \"daemon_pid\": %lu, \"accel\": \"tcg\", \"socket\": \"\\\\\\\\.\\\\pipe\\\\%s\"}", GetProcessId(qemu),
                     GetCurrentProcessId(), U(pipe_name + 9));
            if (b[0] == 'D') {
                n = add(args, 0, "down");
                linux_ondol(args, n, "", 0, false);
                if (!broken("noburn")) TerminateProcess(qemu, 0), WaitForSingleObject(qemu, 5000);
            }
            WriteFile(h, reply, (DWORD)strlen(reply), &got, NULL);
            FlushFileBuffers(h);
            if (b[0] == 'D') return 0;
        }
        DisconnectNamedPipe(h);
    }
}

static int up(const wchar_t *mount) {
    HANDLE h = talk();
    STARTUPINFOW s = {.cb = sizeof s};
    PROCESS_INFORMATION p;
    if (h == INVALID_HANDLE_VALUE) return complain(L"파이프의 이름을 다른 프로그램이 쓰고 있습니다.");
    if (h) return CloseHandle(h), 0;
    if (!CreateProcessW(self, mount ? W(L"ondol --daemon \"%ls\"", mount) : W(L"ondol --daemon"), NULL, NULL, broken("holdoutput"), DETACHED_PROCESS, NULL, NULL, &s, &p)) return 1;
    for (;;) {
        char *b = request("S");
        if (b && *b) return 0;
        if (WaitForSingleObject(p.hProcess, 50) == WAIT_OBJECT_0) return complain(L"기계가 켜지지 않습니다.");
    }
}

/* ---------------------------------------------------------------------- */

static int shell(void) {
    WSADATA w;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t folder[4096];
    size_t n;
    char *port = NULL, b[8192];
    if (!in) in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);       /* wine */
    if (!out) out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (up(NULL)) return 1;
    wcscpy(folder, scratch());
    WSAStartup(0x202, &w);
    bridge(L"shell", folder);
    for (int i = 0; i < 1000 && !port; i++, Sleep(10)) port = load(W(L"%ls\\port", folder), &n);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((u_short)atoi(port ? port : "0")), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) return 1;
    SetConsoleCP(CP_UTF8), SetConsoleOutputCP(CP_UTF8);
    SetConsoleMode(in, ENABLE_WINDOW_INPUT);
    SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | 4 /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */);
    WSAEVENT event = WSACreateEvent();
    WSAEventSelect(s, event, FD_READ | FD_CLOSE);
    int rows = 0, columns = 0;
    for (;;) {
        CONSOLE_SCREEN_BUFFER_INFO info;
        GetConsoleScreenBufferInfo(out, &info);
        int r = info.srWindow.Bottom - info.srWindow.Top + 1, c = info.srWindow.Right - info.srWindow.Left + 1;
        if ((r != rows || c != columns) && !(rows && broken("nowinch"))) {
            rows = r, columns = c;
            char m[5] = {1, (char)r, (char)(r >> 8), (char)c, (char)(c >> 8)};
            send(s, m, 5, 0);
        }
        HANDLE both[2] = {event, in};
        DWORD which = WaitForMultipleObjects(2, both, FALSE, 100);
        if (which == WAIT_OBJECT_0) {
            WSAResetEvent(event);
            int k;
            while ((k = recv(s, b, sizeof b, 0)) > 0) WriteFile(out, b, (DWORD)k, &(DWORD){0}, NULL);
            if (!k) return code_of(folder, 10000);
        } else if (which == WAIT_OBJECT_0 + 1) {
            INPUT_RECORD rec[64];
            DWORD got = 0;
            wchar_t text[64];
            int k = 0;
            ReadConsoleInputW(in, rec, 64, &got);
            for (DWORD i = 0; i < got; i++)
                if (rec[i].EventType == KEY_EVENT && rec[i].Event.KeyEvent.bKeyDown && rec[i].Event.KeyEvent.uChar.UnicodeChar) text[k++] = rec[i].Event.KeyEvent.uChar.UnicodeChar;
            int bytes = WideCharToMultiByte(CP_UTF8, 0, text, k, b + 5, sizeof b - 5, NULL, NULL);
            b[0] = b[3] = b[4] = 0, b[1] = (char)bytes, b[2] = (char)(bytes >> 8);
            if (k) send(s, b, bytes + 5, 0);
        }
    }
}

static int quarantine(const wchar_t *file, const wchar_t *out, const wchar_t *timeout, bool json) {
    char args[40000];
    size_t n = add(args, 0, "quarantine");
    if (broken("tellpath")) input = file;
    n = add(args, n, unix_path(file)), n = add(args, n, "--out"), n = add(args, n, unix_path(out));
    if (timeout) n = add(args, add(args, n, "--timeout"), U(timeout));
    if (json) n = add(args, n, "--json");
    HANDLE qemu = machine(L"ch2");
    int code = linux_ondol(args, n, "", 0, true);
    if (!broken("noburn")) TerminateProcess(qemu, 0), WaitForSingleObject(qemu, 5000);
    if (broken("leavepart")) store(W(L"%ls.part", out), "", 0);
    return code;
}

/* ---------------------------------------------------------------------- */
/* Installing */

static void path_entry(bool make) {
    HKEY k;
    static wchar_t v[32768];
    DWORD type = REG_EXPAND_SZ, size = sizeof v - 2;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Environment", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return;
    bool none = RegQueryValueExW(k, L"Path", NULL, &type, (BYTE *)v, &size) != 0;
    if (none) v[0] = 0, type = REG_EXPAND_SZ;
    if (broken("pathtype")) type = REG_SZ;
    size_t n = wcslen(v);
    wchar_t *at = wcsstr(v, root);
    if (make && !at) {
        /* A mark of our own keeps apart whether there was a `;` at the end, or no value at all. */
        RegSetValueExW(k, L"OndolPath", 0, REG_SZ, (const BYTE *)(none ? L"none" : n && v[n - 1] == L';' ? L"with" : L"without"), 16);
        swprintf(v + n, 32768 - n, L"%ls%ls", n && v[n - 1] != L';' ? L";" : L"", root);
        RegSetValueExW(k, L"Path", 0, type, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2);
    } else if (!make && at) {
        wchar_t was[16] = L"";
        DWORD m = sizeof was - 2;
        RegQueryValueExW(k, L"OndolPath", NULL, NULL, (BYTE *)was, &m);
        *at = 0;
        if (!wcsncmp(was, L"without", 7) && at > v && !broken("semicolon")) at[-1] = 0;
        if (!wcsncmp(was, L"none", 4)) RegDeleteValueW(k, L"Path");
        else RegSetValueExW(k, L"Path", 0, type, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2);
        RegDeleteValueW(k, L"OndolPath");
    }
    RegCloseKey(k);
}

static int install(bool make) {
    wchar_t base[4096], *parts[] = {L"\\Microsoft", L"\\Windows Terminal", L"\\Fragments", L"\\Ondol"}, all[4][4096];
    GetEnvironmentVariableW(L"LOCALAPPDATA", base, 4096);
    for (int i = 0; i < 4; i++) swprintf(all[i], 4096, L"%ls%ls", i ? all[i - 1] : base, parts[i]);
    path_entry(make);
    if (make) {
        for (int i = 0; i < 4; i++) CreateDirectoryW(all[i], NULL);
        char *json = "{\"profiles\": [{\"name\": \"Ondol\", \"commandline\": \"ondol.exe shell\"}]}";
        store(W(L"%ls\\ondol.json", all[3]), json, strlen(json));
    } else {
        DeleteFileW(W(L"%ls\\ondol.json", all[3]));
        for (int i = 3; i >= (broken("leavefolder") ? 3 : 1); i--) RemoveDirectoryW(all[i]);
    }
    return 0;
}

/* ---------------------------------------------------------------------- */
/* The window */

static struct {
    HWND h, button;
    HANDLE event;
    int pages, page, serial;
    void *im[64];
    wchar_t next[40000], file[40000], made[4096], name[300];
    bool picture;
    HANDLE warm;
} ui;
static int(WINAPI *g_open)(const wchar_t *, void **), (WINAPI *g_dispose)(void *), (WINAPI *g_begin)(HDC, void **), (WINAPI *g_draw)(void *, void *, int, int, int, int), (WINAPI *g_end)(void *),
    (WINAPI *g_mode)(void *, int);

static void title(void) {
    SetWindowTextW(ui.h, W(L"Ondol Drop - %d/%d - %ls", ui.page + 1, ui.pages, ui.name));
    InvalidateRect(ui.h, NULL, TRUE);
}

static DWORD WINAPI warm_up(void *x) {
    (void)x;
    Sleep(500);
    ui.warm = machine(L"ch2");
    SetWindowTextW(ui.h, L"Ondol Drop");
    return 0;
}

static void open_file(void) {
    wchar_t folder[4096];
    char args[80000];
    size_t n;
    const wchar_t *slash = wcsrchr(ui.file, L'\\');
    wcsncpy(ui.name, slash ? slash + 1 : ui.file, 200);
    if (broken("box")) MessageBoxW(ui.h, L"?", L"?", 0);
    DWORD a = wcslen(ui.file) < 30000 && ui.file[0] && ui.file[1] == L':' ? GetFileAttributesW(ui.file) : INVALID_FILE_ATTRIBUTES;
    if (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_OFFLINE | 0x400000)) {       /* and INVALID_FILE_ATTRIBUTES */
        if (broken("crashonodd")) *(volatile int *)0 = 1;
        SetWindowTextW(ui.h, W(L"Ondol Drop - 열 수 없음 - %ls", ui.name));
        return;
    }
    SetWindowTextW(ui.h, W(L"Ondol Drop - 여는 중 - %ls", ui.name));
    wcscpy(folder, scratch());
    swprintf(ui.made, 4096, L"%ls\\page.png", folder);
    n = add(args, 0, "quarantine"), n = add(args, n, unix_path(ui.file)), n = add(args, n, "--out"), n = add(args, n, unix_path(ui.made));
    int code = linux_ondol(args, n, "", 0, false);
    if (code) {
        SetWindowTextW(ui.h, W(code == 3 ? L"Ondol Drop - 막음 - %ls" : L"Ondol Drop - 열 수 없음 - %ls", ui.name));
        return;
    }
    for (int i = 0; i < ui.pages; i++) g_dispose(ui.im[i]);
    ui.picture = !wcsstr(ui.name, L".pdf") && !wcsstr(ui.name, L".zip");
    ui.page = 0;
    for (ui.pages = 0; ui.pages < 64; ui.pages++)
        if (g_open(ui.pages ? W(L"%ls\\page-%d.png", folder, ui.pages + 1) : ui.made, &ui.im[ui.pages])) break;
    title();
}

static void save(void) {
    char args[40000];
    wchar_t to[8192];
    wcscpy(to, ui.file);
    wchar_t *dot = wcsrchr(to, L'.');
    if (dot) *dot = 0;
    const wchar_t *kind = ui.picture ? L"png" : L"pdf";
    wchar_t *path = W(L"%ls (안전).%ls", to, kind);
    for (int i = 2; GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES && !broken("overwrite"); i++) path = W(L"%ls (안전) (%d).%ls", to, i, kind);
    size_t n = add(args, 0, "quarantine");
    n = add(args, n, unix_path(ui.file)), n = add(args, n, "--out"), n = add(args, n, unix_path(path));
    if (broken("savesoriginal")) CopyFileW(ui.file, path, FALSE);
    else linux_ondol(args, n, "", 0, false);
}

static DWORD WINAPI save_thread(void *x) {
    (void)x;
    save();
    return 0;
}

static DWORD WINAPI worker(void *x) {
    (void)x;
    while (WaitForSingleObject(ui.event, INFINITE) == WAIT_OBJECT_0) {
        wcscpy(ui.file, ui.next);
        open_file();
    }
    return 0;
}

static LRESULT CALLBACK window(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DROPFILES || m == WM_APP) {
        ui.next[0] = 0;
        if (m == WM_APP) {          /* wine does not carry the handle of a drop to another process: g17w_attack for wine leaves a file */
            size_t n;
            char *b = load(W(L"%ls\\g17w-work\\drop-%d", root, (int)w), &n);
            if (b && n >= 2) memcpy(ui.next, b, n < sizeof ui.next ? n : sizeof ui.next - 2);
        } else {
            DragQueryFileW((HDROP)w, 0, ui.next, 40000);
            DragFinish((HDROP)w);
        }
        if (broken("blocks")) wcscpy(ui.file, ui.next), open_file();
        else if (ui.next[0] || broken("crashonodd")) SetEvent(ui.event);
        return 0;
    }
    if (m == WM_KEYDOWN && (w == VK_RIGHT || w == VK_NEXT) && ui.page + 1 < ui.pages) ui.page++, title();
    if (m == WM_KEYDOWN && (w == VK_LEFT || w == VK_PRIOR) && ui.page > 0) ui.page--, title();
    if (m == WM_COMMAND) CloseHandle(CreateThread(NULL, 0, save_thread, NULL, 0, NULL));
    if (m == WM_PAINT || m == WM_PRINTCLIENT) {
        PAINTSTRUCT ps;
        HDC dc = m == WM_PAINT ? BeginPaint(h, &ps) : (HDC)w;
        void *g;
        if (ui.pages && !broken("blankwindow")) {
            g_begin(dc, &g), g_mode(g, 5);
            g_draw(g, ui.im[broken("samepage") ? 0 : ui.page], 0, 0, 480, 640);
            g_end(g);
        }
        if (m == WM_PAINT) EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(h, m, w, l);
}

static int drop_ui(void) {
    WNDCLASSW c = {.lpfnWndProc = window, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"OndolDrop", .hbrBackground = GetStockObject(WHITE_BRUSH)};
    struct { UINT32 version; void *callback; BOOL a, b; } in = {1, NULL, FALSE, FALSE};
    ULONG_PTR session;
    HMODULE g = LoadLibraryW(L"gdiplus.dll");
    ((int(WINAPI *)(ULONG_PTR *, void *, void *))(void *)GetProcAddress(g, "GdiplusStartup"))(&session, &in, NULL);
    *(void **)&g_open = (void *)GetProcAddress(g, "GdipCreateBitmapFromFile"), *(void **)&g_dispose = (void *)GetProcAddress(g, "GdipDisposeImage");
    *(void **)&g_begin = (void *)GetProcAddress(g, "GdipCreateFromHDC"), *(void **)&g_draw = (void *)GetProcAddress(g, "GdipDrawImageRectI");
    *(void **)&g_end = (void *)GetProcAddress(g, "GdipDeleteGraphics"), *(void **)&g_mode = (void *)GetProcAddress(g, "GdipSetInterpolationMode");
    RegisterClassW(&c);
    ui.h = CreateWindowExW(0, c.lpszClassName, L"Ondol Drop - 준비 중", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 520, 760, NULL, NULL, c.hInstance, NULL);
    ui.button = CreateWindowExW(0, L"BUTTON", L"안전 파일로 저장(PDF/PNG)", WS_CHILD | WS_VISIBLE, 10, 650, 300, 30, ui.h, (HMENU)1, c.hInstance, NULL);
    DragAcceptFiles(ui.h, TRUE);
    ui.event = CreateEventW(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, worker, NULL, 0, NULL));
    CloseHandle(CreateThread(NULL, 0, warm_up, NULL, 0, NULL));
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    if (!broken("noburn")) TerminateProcess(ui.warm, 0);
    return 0;
}

/* ---------------------------------------------------------------------- */

int wmain(int argc, wchar_t **argv) {
    HANDLE t;
    union { TOKEN_USER u; char b[256]; } u;
    DWORD n;
    GetModuleFileNameW(NULL, self, 4096);
    if (wcsstr(self, L"qemu-system")) {
        Sleep(INFINITE);
        return 0;
    }
    wcscpy(root, self);
    *wcsrchr(root, L'\\') = 0;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    GetTokenInformation(t, TokenUser, &u, sizeof u, &n);
    ConvertSidToStringSidW(u.u.User.Sid, &user);
    unsigned long long hash = 14695981039346656037ull;
    for (wchar_t *p = root; *p; p++) hash = (hash ^ *p) * 1099511628211ull;
    swprintf(pipe_name, 512, L"\\\\.\\pipe\\ondol-%ls-%016llx", user, hash);
    const wchar_t *what = argc > 1 ? argv[1] : L"drop", *mount = NULL, *out = NULL, *timeout = NULL, *file = NULL;
    bool json = false;
    int i;
    for (i = 2; i < argc && wcscmp(argv[i], L"--"); i++) {
        if (!wcscmp(argv[i], L"--mount") && i + 1 < argc) mount = argv[++i];
        else if (!wcscmp(argv[i], L"--out") && i + 1 < argc) out = argv[++i];
        else if (!wcscmp(argv[i], L"--timeout") && i + 1 < argc) timeout = argv[++i];
        else if (!wcscmp(argv[i], L"--json")) json = true;
        else file = argv[i];
    }
    if (!wcscmp(what, L"--daemon")) return daemon_main(file);
    if (!wcscmp(what, L"up")) return up(mount);
    if (!wcscmp(what, L"down")) return request("D"), 0;
    if (!wcscmp(what, L"shell")) return shell();
    if (!wcscmp(what, L"quarantine")) return quarantine(file, out, timeout, json);
    if (!wcscmp(what, L"install") || !wcscmp(what, L"uninstall")) return install(what[0] == L'i');
    if (!wcscmp(what, L"drop")) return drop_ui();
    if (!wcscmp(what, L"doctor") || !wcscmp(what, L"status")) {
        const char *b = what[0] == L'd' ? "{\"accel\": \"tcg\", \"mode\": \"portable\"}" : request("S");
        if (!b) b = "{\"state\": \"down\"}";
        put(STD_OUTPUT_HANDLE, b, strlen(b));
        return 0;
    }
    if (!wcscmp(what, L"run")) {
        static char args[1 << 20];
        size_t at = add(args, 0, "run"), have = 0, room = 1 << 22;
        char *in = malloc(room);
        if (up(NULL)) return 1;
        for (; i < argc; i++) at = add(args, at, U(argv[i]));
        while (have < room && ReadFile(GetStdHandle(STD_INPUT_HANDLE), in + have, (DWORD)(room - have), &n, NULL) && n) have += n;
        return linux_ondol(args, at, in, have, true);
    }
    return 2;
}
