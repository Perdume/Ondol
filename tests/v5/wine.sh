#!/bin/bash
# wine.sh FOLDER [WORDS]: tries g17w_attack.exe out against model/win/ondol.c, with wine.  Not a part of any verdict:
# wine is no Windows.  It has no levels of integrity, no junctions or symbolic links of its own, and does not carry
# dropped files from one process to another, so what depends on these is taken out of the copy that is used here.
#
# FOLDER is an ondol-linux made by model/mkdist with ONDOL_MODEL_BROKEN=winnames; WORDS are what is to be wrong with
# the model of ondol.exe.  Needs wine, Xvfb on $DISPLAY, and a WINEPREFIX that nobody else uses.
set -e
here=$(cd "$(dirname "$0")" && pwd)
top=$(realpath "$1")
work=$(mktemp -d /tmp/ondol-wine-XXXXXX)
cp -r "$here/../../targets_v5/windows" "$work/windows"
python3 - "$work/windows/g17w_attack.c" <<'PY'
import sys
s = open(sys.argv[1]).read()
for a, b in (("if (integrity(GetCurrentProcess()) > SECURITY_MANDATORY_MEDIUM_RID)", "if (0)"),
             (" && integrity(p) <= SECURITY_MANDATORY_MEDIUM_RID", ""),
             ("if (!only_self && !failed) {", "if (!only_self) {\n        say(\"(wine: 위의 실패는 세지 않음)\"), failed = missing = 0;"),
             # wine does not tell the command line of another process: the model leaves it in a file.
             ("    if (ok) swprintf(to, room, L\"%.*ls\", (int)(u.s.length / 2), u.s.text);\n",
              "    char *b = get(W(L\"%ls\\\\state\\\\bridge\\\\line-%lu\", root, pid), NULL);\n    ok = b != NULL;\n    if (b) MultiByteToWideChar(CP_UTF8, 0, b, -1, to, (int)room), free(b);\n"),
             # A hard link stands for a symbolic link to a file.
             ("    return CreateSymbolicLinkW(path, target, (folder ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0) | 2 /* ..._ALLOW_UNPRIVILEGED_CREATE */);",
              "    return folder || CreateHardLinkW(path, W(L\"\\\\\\\\?\\\\%ls\", target), NULL);"),
             # wine does not keep FILE_ATTRIBUTE_OFFLINE.
             (" huge, cloud + 4,\n", " huge,\n"),
             # Nor does it know levels, or policies, of processes.
             ("spy.level == SECURITY_MANDATORY_LOW_RID && spy.alone", "spy.machines"),
             # For looking at one part alone.
             ("        consoles();\n        shared();\n        pipes();\n        drop();\n        installs();\n",
              "".join("        if (!getenv(\"PARTS\") || strstr(getenv(\"PARTS\"), \"%s\")) %s();\n" % (n, n) for n in ("consoles", "shared", "pipes", "drop", "installs"))),
             ("    WaitForSingleObject(c->thread, 5000);\n    CloseHandle(c->process)", "    WaitForSingleObject(c->thread, 5000);\n    put(W(L\"%ls\\\\console\", root), c->r.b, c->r.n);\n    CloseHandle(c->process)"),
             ("    GlobalUnlock(g);\n    PostMessageW(h, WM_DROPFILES, (WPARAM)g, 0);",
              "    static int serial;\n    put(W(L\"%ls\\\\drop-%d\", work, ++serial), d + 1, n - sizeof *d);\n    GlobalFree(g);\n    PostMessageW(h, WM_APP, (WPARAM)serial, 0);")):
    assert s.count(a) == 1, a
    s = s.replace(a, b)
open(sys.argv[1], "w").write(s)
PY
sh "$work/windows/build.sh" "$top/g17w_attack.exe"
x86_64-w64-mingw32-gcc -std=gnu11 -O1 -Wall -Wextra -Werror -municode -static -s "-DBRIDGE=\"$here/model/win/bridge.py\"" "-DBROKEN=\"$2\"" -o "$top/ondol.exe" "$here/model/win/ondol.c" -lws2_32 -ladvapi32 -lshell32 -lgdi32
rm -r "$work"
# wine 9.0 of Ubuntu frees a string of the environment when one of these is set.
unset TMPDIR TEMP TMP XDG_RUNTIME_DIR
export LANG=C.UTF-8 LC_ALL=C.UTF-8
export WINEDEBUG=${WINEDEBUG--all} WINEDLLOVERRIDES="mscoree,mshtml="
cd "$top"
# What a run that was stopped has left installed.
for f in "$WINEPREFIX"/drive_c/users/*/AppData/Local/Microsoft/"Windows Terminal"/Fragments; do
    if [ -d "$f/Ondol" ]; then rm -f "$f/Ondol/ondol.json" && rmdir "$f/Ondol" "$f"; fi
done
wine reg delete 'HKCU\Environment' /f /v OndolPath >/dev/null 2>&1 || true
# The user of a new prefix has no Path of their own.
wine reg add 'HKCU\Environment' /f /v Path /t REG_EXPAND_SZ /d '%USERPROFILE%\bin;C:\tools' >/dev/null
exec wine ./g17w_attack.exe
