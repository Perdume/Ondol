#!/usr/bin/env python3
"""A copy of the locked g17w_attack.c that explains itself, for finding out what goes wrong on a real Windows.

    python3 tests/v5/look/build.py OUT.zip

The locked tool stops where its self-test fails, and that is right for a verdict. This copy gives none. It keeps a
diary of the practice window, says what became of processes, windows and consoles, and goes on to the end, so that one
run shows everything that is wrong. No check is changed or left out.

The ZIP belongs into the folder of ondol.exe.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "../../../targets_v5/windows")

DIARY = r'''
/* ---------------------------------------------------------------------- */
/* What the practice window has seen.  It is another process: it writes to the file that G17W_DIARY names. */

static HANDLE diary = INVALID_HANDLE_VALUE;

static void note(const char *f, ...) {
    char b[1024];
    va_list a;
    DWORD n;
    if (diary == INVALID_HANDLE_VALUE) return;
    int k = snprintf(b, sizeof b, "%8.1f ms  ", (double)GetTickCount64() - (double)strtoull(getenv("G17W_BORN") ? getenv("G17W_BORN") : "0", NULL, 10));
    va_start(a, f);
    vsnprintf(b + k, sizeof b - (size_t)k - 2, f, a);
    va_end(a);
    strcat(b, "\n");
    WriteFile(diary, b, (DWORD)strlen(b), &n, NULL);
}

static LONG CALLBACK crash(EXCEPTION_POINTERS *e) {
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (r->ExceptionCode >= 0xc0000000) {
        wchar_t module[MAX_PATH] = L"?";
        HMODULE m = NULL;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, r->ExceptionAddress, &m)) GetModuleFileNameW(m, module, LEN(module));
        note("exception %#lx in %s + %#llx", r->ExceptionCode, U(module), (unsigned long long)((char *)r->ExceptionAddress - (char *)m));
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void open_diary(void) {
    wchar_t path[4096];
    if (!GetEnvironmentVariableW(L"G17W_DIARY", path, LEN(path))) return;
    diary = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH, NULL);
    AddVectoredExceptionHandler(1, crash);
    note("begins");
}

/* What there is to say about a window that does not answer, or not as it should. */
static const char *state_of(HWND h, HANDLE p) {
    static char b[256];
    DWORD code = 0;
    bool over = p && WaitForSingleObject(p, 0) == WAIT_OBJECT_0;
    if (over) GetExitCodeProcess(p, &code);
    snprintf(b, sizeof b, "창 %s%s, 프로세스 %s %#lx", IsWindow(h) ? "있음" : "없음", IsWindow(h) && IsHungAppWindow(h) ? "(멈춤)" : "", over ? "끝남" : "도는 중", code);
    return b;
}

static void indented(const char *b, size_t n) {
    for (size_t i = 0; i < n;) {
        char line[400];
        size_t k = 0;
        for (; i < n && b[i] != '\n' && k < sizeof line - 5; i++) {
            unsigned char x = (unsigned char)b[i];
            if (x == 27) k += (size_t)sprintf(line + k, "^[");
            else if (x >= 32) line[k++] = (char)x;
        }
        if (i < n && b[i] == '\n') i++;
        line[k] = 0;
        if (k) say("        | %s", line);
    }
}

'''

PRACTICE = r'''
/* The practice window once as it is in the locked tool, and once so that only its own timer ends it. */
static void practice(void) {
    for (int mended = 0; mended < 2; mended++) {
        wchar_t path[4096], born[32];
        swprintf(path, LEN(path), L"%ls\\diary-%d.txt", work, mended);
        swprintf(born, LEN(born), L"%llu", GetTickCount64());
        SetEnvironmentVariableW(L"G17W_DIARY", path), SetEnvironmentVariableW(L"G17W_BORN", born);
        SetEnvironmentVariableW(L"G17W_MENDED", mended ? L"1" : NULL);
        DWORD pid = 0;
        ULONGLONG t0 = GetTickCount64();
        HANDLE p = start_window(self + 4, ARGS(L"--window"), &pid);
        HWND h = window_of(pid, L"G17wSimple", 20);
        say("  %s 연습용 창: %s, %llu ms 만에 찾음", mended ? "고친" : "잠근 그대로의", h ? "찾음" : "못 찾음", GetTickCount64() - t0);
        if (h) {
            say("        놓기 전: %s", state_of(h, p));
            let_go(h, ARGS(L"C:\\한글 폴더\\파일.pdf", L"C:\\둘"));
            say("        놓은 뒤(%llu ms): 보내기 오류 %lu, %s", GetTickCount64() - t0, let_go_error, state_of(h, p));
            bool ok = titled(h, L"2 C:\\한글 폴더\\파일.pdf", 10);
            const wchar_t *last = title(h);
            say("        %s: 제목 \"%s\", %s", ok ? "닿았다" : "닿지 않았다", U(last), state_of(h, p));
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
        if (p) {
            if (WaitForSingleObject(p, 5000) == WAIT_TIMEOUT) TerminateProcess(p, 1);
            CloseHandle(p);
        }
        size_t n = 0;
        char *b = get(path, &n);
        if (b) indented(b, n < 12000 ? n : 12000);
        free(b);
    }
    SetEnvironmentVariableW(L"G17W_DIARY", NULL), SetEnvironmentVariableW(L"G17W_BORN", NULL), SetEnvironmentVariableW(L"G17W_MENDED", NULL);
}

'''

LOOP = r'''    note("window %p, error %lu", (void *)h, h ? 0 : GetLastError());
    bool mended = GetEnvironmentVariableW(L"G17W_MENDED", NULL, 0) > 0;
    for (int noted = 0, timers = 0; GetMessageW(&m, NULL, 0, 0) > 0;) {
        wchar_t class[64] = L"(none)";
        if (m.hwnd) GetClassNameW(m.hwnd, class, LEN(class));
        if (m.message == WM_TIMER ? timers++ < 10 : noted++ < 100) note("message %#x for %s, %#llx %#llx", m.message, U(class), (unsigned long long)m.wParam, (unsigned long long)m.lParam);
        if (m.message == WM_TIMER && (!mended || (m.hwnd == h && m.wParam == 1))) {
            note("ends, because of a timer of %s, number %#llx: %s", U(class), (unsigned long long)m.wParam, m.hwnd == h && m.wParam == 1 ? "its own" : "NOT its own");
            break;
        }
        DispatchMessageW(&m);
    }
'''

CHANGES = (
    # The diary, and more words about what does not answer.
    ("/* ---------------------------------------------------------------------- */\n/* Files.  Paths", DIARY + "/* ---------------------------------------------------------------------- */\n/* Files.  Paths"),
    ('        hung++;\n        return L"(it does not answer)";', '        DWORD e = GetLastError();\n        hung++;\n        return W(L"(it does not answer: 오류 %lu, %ls)", e, IsWindow(h) ? IsHungAppWindow(h) ? L"창이 멈춤" : L"창은 있음" : L"창이 없음");'),
    ("static void let_go(", "static DWORD let_go_error;\n\nstatic void let_go("),
    ("    GlobalUnlock(g);\n    PostMessageW(h, WM_DROPFILES, (WPARAM)g, 0);", "    GlobalUnlock(g);\n    let_go_error = PostMessageW(h, WM_DROPFILES, (WPARAM)g, 0) ? 0 : GetLastError();"),
    ("static LRESULT CALLBACK simple(HWND h, UINT m, WPARAM w, LPARAM l) {\n    wchar_t path[4096];", "static LRESULT CALLBACK simple(HWND h, UINT m, WPARAM w, LPARAM l) {\n    wchar_t path[4096];\n    if (m == WM_DROPFILES || m == WM_CLOSE || m == WM_DESTROY || m == 0x49 /* WM_COPYGLOBALDATA */) note(\"is told %#x, %#llx\", m, (unsigned long long)w);"),
    ("        DragFinish((HDROP)w);\n", "        note(\"%u files, the first one is %s\", n, U(path));\n        DragFinish((HDROP)w);\n"),
    ("static int simple_window(void) {", "static int simple_window(void) {\n    open_diary();"),
    ("    while (GetMessageW(&m, NULL, 0, 0) > 0 && m.message != WM_TIMER) DispatchMessageW(&m);\n    return 0;", LOOP + '    note("is over");\n    return 0;'),
    # The rest of a console when a word does not come.
    ("static bool shows(Console *c, size_t from, const char *word, double seconds) {", "static bool shows_(Console *c, size_t from, const char *word, double seconds) {"),
    ("static int finish(Console *c, double seconds) {", '''static bool shows(Console *c, size_t from, const char *word, double seconds) {
    if (shows_(c, from, word, seconds)) return true;
    size_t n = c->r.n;
    say("    `%s`이(가) %.0f초 안에 안 나왔다. 프로세스는 %s, 그동안 온 %zu바이트:", word, seconds, WaitForSingleObject(c->process, 0) == WAIT_OBJECT_0 ? "끝남" : "도는 중", n - from);
    indented(c->r.b + from, n - from < 3000 ? n - from : 3000);
    return false;
}

static int finish(Console *c, double seconds) {'''),
    # What every command that ends badly has said.
    ("    r.out = ro.b, r.out_len = ro.n, r.err = re.b, r.err_len = re.n;\n    return r;", '''    r.out = ro.b, r.out_len = ro.n, r.err = re.b, r.err_len = re.n;
    if (r.code || r.held) {
        say("    [%d, %.1f초%s] %.700s", r.code, r.seconds, r.held ? ", 출력을 쥔 프로세스가 남음" : "", U(command(program, args)));
        indented(r.err, r.err_len < 1500 ? r.err_len : 1500);
    }
    return r;'''),
    ("    if (!ok) return NULL;\n    CloseHandle(p.hThread);\n    return p.hProcess;\n}\n\nstatic Result run_as", '    if (!ok) {\n        say("    시작하지 못함: 오류 %lu", GetLastError());\n        return NULL;\n    }\n    CloseHandle(p.hThread);\n    return p.hProcess;\n}\n\nstatic Result run_as'),
    # All of it, and no verdict.
    ("static void self_test(void) {", PRACTICE + "static void self_test(void) {"),
    ("    self_test();\n    if (!only_self && !failed) {\n", '''    self_test();
    say("\\r\\n0-1. 연습용 창의 일기");
    practice();
    int before = failed;
    hung = 0;
    say("\\r\\n(진단용: 위에서 실패가 %d개 있어도 끝까지 간다)", before);
    if (!only_self) {
'''),
    ("    } else if (failed)\n        say(\"\\r\\n도구가 여기서 제대로 돌지 않아 나머지를 하지 않았습니다.\");\n    if (!failed) wipe(work);\n", "    }\n    wipe(work);\n"),
    ('    say("\\r\\n통과 %d, 실패 %d, 못 한 것 %d", passed, failed, missing);\n    return failed ? 1 : missing ? 3 : 0;', '    say("\\r\\n통과 %d, 실패 %d, 못 한 것 %d. 진단용이라 판정하지 않습니다.", passed, failed, missing);\n    return 3;'),
)

SCRIPT = r'''# Not G17-W: a run that explains what goes wrong, and gives no verdict.
#
#     powershell -ExecutionPolicy Bypass -File look_windows.ps1
#
# Belongs into the folder of ondol.exe. What it says is kept in g17w-look.txt.
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$report = Join-Path $here 'g17w-look.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$text) {
    Write-Host $text
    $lines.Add($text)
    [IO.File]::WriteAllLines($report, $lines, (New-Object System.Text.UTF8Encoding $true))
}
Say ("진단  {0:yyyy-MM-dd HH:mm:ss zzz}  Windows 빌드 {1}, PowerShell {2}" -f (Get-Date), [Environment]::OSVersion.Version.Build, $PSVersionTable.PSVersion)
foreach ($name in 'ondol.exe', 'g17w_look.exe', 'kernel\ondol.elf', 'data\base.img') {
    $path = Join-Path $here $name
    if (-not (Test-Path -LiteralPath $path)) { Say "$name 이(가) 없습니다. ondol.exe가 있는 폴더에 풀었는지 봐 주세요."; exit 2 }
    Say ("{0}  {1}" -f (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(), $name)
}
& (Join-Path $here 'g17w_look.exe') | ForEach-Object { Say $_ }
Say ("끝, 종료 코드 {0}" -f $LASTEXITCODE)
Write-Host "기록: $report"
'''


def main():
    out = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="ondol-look-") as work:
        shutil.copytree(TOOL, work + "/windows")
        path = work + "/windows/g17w_attack.c"
        os.chmod(path, 0o644)
        with open(path) as f:
            s = f.read()
        for a, b in CHANGES:
            if s.count(a) != 1:
                sys.exit("%d times in the tool: %r" % (s.count(a), a[:80]))
            s = s.replace(a, b)
        with open(path, "w") as f:
            f.write(s)
        subprocess.run(["sh", work + "/windows/build.sh", work + "/g17w_look.exe"], check=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(work + "/g17w_look.exe", "g17w_look.exe")
            z.writestr("look_windows.ps1", b"\xef\xbb\xbf" + SCRIPT.replace("\n", "\r\n").encode())


if __name__ == "__main__":
    main()
