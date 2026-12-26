windows_link::link!("user32.dll" "system" fn BeginPaint(hwnd : HWND, lppaint : LPPAINTSTRUCT) -> HDC);
windows_link::link!("kernel32.dll" "system" fn CancelIoEx(hfile : HANDLE, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("user32.dll" "system" fn CloseClipboard() -> BOOL);
windows_link::link!("kernel32.dll" "system" fn CloseHandle(hobject : HANDLE) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn CompareStringOrdinal(lpstring1 : LPCWCH, cchcount1 : i32, lpstring2 : LPCWCH, cchcount2 : i32, bignorecase : BOOL) -> i32);
windows_link::link!("kernel32.dll" "system" fn ConnectNamedPipe(hnamedpipe : HANDLE, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn ConvertSidToStringSidW(sid : PSID, stringsid : *mut PWSTR) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(stringsecuritydescriptor : PCWSTR, stringsdrevision : DWORD, securitydescriptor : *mut PSECURITY_DESCRIPTOR, securitydescriptorsize : PULONG) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn ConvertStringSidToSidW(stringsid : PCWSTR, sid : *mut PSID) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn CreateEventW(lpeventattributes : LPSECURITY_ATTRIBUTES, bmanualreset : BOOL, binitialstate : BOOL, lpname : PCWSTR) -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn CreateFileW(lpfilename : PCWSTR, dwdesiredaccess : DWORD, dwsharemode : DWORD, lpsecurityattributes : LPSECURITY_ATTRIBUTES, dwcreationdisposition : DWORD, dwflagsandattributes : DWORD, htemplatefile : HANDLE) -> HANDLE);
windows_link::link!("gdi32.dll" "system" fn CreateFontIndirectW(lplf : *const LOGFONTW) -> HFONT);
windows_link::link!("kernel32.dll" "system" fn CreateJobObjectW(lpjobattributes : LPSECURITY_ATTRIBUTES, lpname : PCWSTR) -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn CreateNamedPipeW(lpname : PCWSTR, dwopenmode : DWORD, dwpipemode : DWORD, nmaxinstances : DWORD, noutbuffersize : DWORD, ninbuffersize : DWORD, ndefaulttimeout : DWORD, lpsecurityattributes : LPSECURITY_ATTRIBUTES) -> HANDLE);
windows_link::link!("advapi32.dll" "system" fn CreateProcessAsUserW(htoken : HANDLE, lpapplicationname : PCWSTR, lpcommandline : PWSTR, lpprocessattributes : LPSECURITY_ATTRIBUTES, lpthreadattributes : LPSECURITY_ATTRIBUTES, binherithandles : BOOL, dwcreationflags : DWORD, lpenvironment : LPVOID, lpcurrentdirectory : PCWSTR, lpstartupinfo : LPSTARTUPINFOW, lpprocessinformation : LPPROCESS_INFORMATION) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn CreateProcessW(lpapplicationname : PCWSTR, lpcommandline : PWSTR, lpprocessattributes : LPSECURITY_ATTRIBUTES, lpthreadattributes : LPSECURITY_ATTRIBUTES, binherithandles : BOOL, dwcreationflags : DWORD, lpenvironment : LPVOID, lpcurrentdirectory : PCWSTR, lpstartupinfo : LPSTARTUPINFOW, lpprocessinformation : LPPROCESS_INFORMATION) -> BOOL);
windows_link::link!("user32.dll" "system" fn CreateWindowExW(dwexstyle : DWORD, lpclassname : PCWSTR, lpwindowname : PCWSTR, dwstyle : DWORD, x : i32, y : i32, nwidth : i32, nheight : i32, hwndparent : HWND, hmenu : HMENU, hinstance : HINSTANCE, lpparam : LPVOID) -> HWND);
windows_link::link!("user32.dll" "system" fn DefWindowProcW(hwnd : HWND, msg : UINT, wparam : WPARAM, lparam : LPARAM) -> LRESULT);
windows_link::link!("gdi32.dll" "system" fn DeleteObject(ho : HGDIOBJ) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn DeleteProcThreadAttributeList(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST));
windows_link::link!("user32.dll" "system" fn DestroyWindow(hwnd : HWND) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn DeviceIoControl(hdevice : HANDLE, dwiocontrolcode : DWORD, lpinbuffer : LPVOID, ninbuffersize : DWORD, lpoutbuffer : LPVOID, noutbuffersize : DWORD, lpbytesreturned : LPDWORD, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn DisconnectNamedPipe(hnamedpipe : HANDLE) -> BOOL);
windows_link::link!("user32.dll" "system" fn DispatchMessageW(lpmsg : *const MSG) -> LRESULT);
windows_link::link!("shell32.dll" "system" fn DragAcceptFiles(hwnd : HWND, faccept : BOOL));
windows_link::link!("shell32.dll" "system" fn DragFinish(hdrop : HDROP));
windows_link::link!("shell32.dll" "system" fn DragQueryFileW(hdrop : HDROP, ifile : UINT, lpszfile : PWSTR, cch : UINT) -> UINT);
windows_link::link!("user32.dll" "system" fn DrawTextW(hdc : HDC, lpchtext : PCWSTR, cchtext : i32, lprc : LPRECT, format : UINT) -> i32);
windows_link::link!("kernel32.dll" "system" fn DuplicateHandle(hsourceprocesshandle : HANDLE, hsourcehandle : HANDLE, htargetprocesshandle : HANDLE, lptargethandle : LPHANDLE, dwdesiredaccess : DWORD, binherithandle : BOOL, dwoptions : DWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn DuplicateTokenEx(hexistingtoken : HANDLE, dwdesiredaccess : DWORD, lptokenattributes : LPSECURITY_ATTRIBUTES, impersonationlevel : SECURITY_IMPERSONATION_LEVEL, tokentype : TOKEN_TYPE, phnewtoken : PHANDLE) -> BOOL);
windows_link::link!("user32.dll" "system" fn EnableWindow(hwnd : HWND, benable : BOOL) -> BOOL);
windows_link::link!("user32.dll" "system" fn EndPaint(hwnd : HWND, lppaint : *const PAINTSTRUCT) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn ExpandEnvironmentStringsW(lpsrc : PCWSTR, lpdst : PWSTR, nsize : DWORD) -> DWORD);
windows_link::link!("user32.dll" "system" fn FillRect(hdc : HDC, lprc : *const RECT, hbr : HBRUSH) -> i32);
windows_link::link!("kernel32.dll" "system" fn FlushFileBuffers(hfile : HANDLE) -> BOOL);
windows_link::link!("user32.dll" "system" fn FrameRect(hdc : HDC, lprc : *const RECT, hbr : HBRUSH) -> i32);
windows_link::link!("kernel32.dll" "system" fn FreeConsole() -> BOOL);
windows_link::link!("kernel32.dll" "system" fn FreeLibrary(hlibmodule : HMODULE) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetAce(pacl : PACL, dwaceindex : DWORD, pace : *mut LPVOID) -> BOOL);
windows_link::link!("user32.dll" "system" fn GetClientRect(hwnd : HWND, lprect : LPRECT) -> BOOL);
windows_link::link!("user32.dll" "system" fn GetClipboardData(uformat : UINT) -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn GetComputerNameW(lpbuffer : PWSTR, nsize : LPDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetConsoleMode(hconsolehandle : HANDLE, lpmode : LPDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetConsoleProcessList(lpdwprocesslist : LPDWORD, dwprocesscount : DWORD) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn GetConsoleScreenBufferInfo(hconsoleoutput : HANDLE, lpconsolescreenbufferinfo : PCONSOLE_SCREEN_BUFFER_INFO) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetCurrentProcess() -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn GetCurrentThread() -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn GetDiskFreeSpaceExW(lpdirectoryname : PCWSTR, lpfreebytesavailabletocaller : PULARGE_INTEGER, lptotalnumberofbytes : PULARGE_INTEGER, lptotalnumberoffreebytes : PULARGE_INTEGER) -> BOOL);
windows_link::link!("user32.dll" "system" fn GetDpiForWindow(hwnd : HWND) -> UINT);
windows_link::link!("kernel32.dll" "system" fn GetExitCodeProcess(hprocess : HANDLE, lpexitcode : LPDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetFileInformationByHandle(hfile : HANDLE, lpfileinformation : LPBY_HANDLE_FILE_INFORMATION) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetFileInformationByHandleEx(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetFileType(hfile : HANDLE) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn GetFinalPathNameByHandleW(hfile : HANDLE, lpszfilepath : PWSTR, cchfilepath : DWORD, dwflags : DWORD) -> DWORD);
windows_link::link!("user32.dll" "system" fn GetFocus() -> HWND);
windows_link::link!("user32.dll" "system" fn GetKeyState(nvirtkey : i32) -> SHORT);
windows_link::link!("kernel32.dll" "system" fn GetLastError() -> DWORD);
windows_link::link!("advapi32.dll" "system" fn GetLengthSid(psid : PSID) -> DWORD);
windows_link::link!("user32.dll" "system" fn GetMessageW(lpmsg : LPMSG, hwnd : HWND, wmsgfiltermin : UINT, wmsgfiltermax : UINT) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetModuleHandleW(lpmodulename : PCWSTR) -> HMODULE);
windows_link::link!("kernel32.dll" "system" fn GetNamedPipeClientProcessId(pipe : HANDLE, clientprocessid : PULONG) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetNamedPipeServerProcessId(pipe : HANDLE, serverprocessid : PULONG) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetOverlappedResult(hfile : HANDLE, lpoverlapped : LPOVERLAPPED, lpnumberofbytestransferred : LPDWORD, bwait : BOOL) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetProcAddress(hmodule : HMODULE, lpprocname : PCSTR) -> FARPROC);
windows_link::link!("kernel32.dll" "system" fn GetProcessId(process : HANDLE) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn GetProcessTimes(hprocess : HANDLE, lpcreationtime : LPFILETIME, lpexittime : LPFILETIME, lpkerneltime : LPFILETIME, lpusertime : LPFILETIME) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetSecurityInfo(handle : HANDLE, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, ppsidowner : *mut PSID, ppsidgroup : *mut PSID, ppdacl : *mut PACL, ppsacl : *mut PACL, ppsecuritydescriptor : *mut PSECURITY_DESCRIPTOR) -> DWORD);
windows_link::link!("advapi32.dll" "system" fn GetSidSubAuthority(psid : PSID, nsubauthority : DWORD) -> PDWORD);
windows_link::link!("advapi32.dll" "system" fn GetSidSubAuthorityCount(psid : PSID) -> PUCHAR);
windows_link::link!("kernel32.dll" "system" fn GetStdHandle(nstdhandle : DWORD) -> HANDLE);
windows_link::link!("user32.dll" "system" fn GetSysColor(nindex : i32) -> DWORD);
windows_link::link!("user32.dll" "system" fn GetSysColorBrush(nindex : i32) -> HBRUSH);
windows_link::link!("kernel32.dll" "system" fn GetSystemDirectoryW(lpbuffer : PWSTR, usize : UINT) -> UINT);
windows_link::link!("advapi32.dll" "system" fn GetTokenInformation(tokenhandle : HANDLE, tokeninformationclass : TOKEN_INFORMATION_CLASS, tokeninformation : LPVOID, tokeninformationlength : DWORD, returnlength : PDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetVolumeInformationByHandleW(hfile : HANDLE, lpvolumenamebuffer : PWSTR, nvolumenamesize : DWORD, lpvolumeserialnumber : LPDWORD, lpmaximumcomponentlength : LPDWORD, lpfilesystemflags : LPDWORD, lpfilesystemnamebuffer : PWSTR, nfilesystemnamesize : DWORD) -> BOOL);
#[cfg(target_arch = "x86")]
windows_link::link!("user32.dll" "system" "GetWindowLongW" fn GetWindowLongPtrW(hwnd : HWND, nindex : i32) -> LONG);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_link::link!("user32.dll" "system" fn GetWindowLongPtrW(hwnd : HWND, nindex : i32) -> LONG_PTR);
windows_link::link!("advapi32.dll" "system" fn ImpersonateNamedPipeClient(hnamedpipe : HANDLE) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn InitializeProcThreadAttributeList(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST, dwattributecount : DWORD, dwflags : DWORD, lpsize : PSIZE_T) -> BOOL);
windows_link::link!("user32.dll" "system" fn InvalidateRect(hwnd : HWND, lprect : *const RECT, berase : BOOL) -> BOOL);
windows_link::link!("user32.dll" "system" fn IsDialogMessageW(hdlg : HWND, lpmsg : LPMSG) -> BOOL);
windows_link::link!("user32.dll" "system" fn LoadCursorW(hinstance : HINSTANCE, lpcursorname : PCWSTR) -> HCURSOR);
windows_link::link!("user32.dll" "system" fn LoadIconW(hinstance : HINSTANCE, lpiconname : PCWSTR) -> HICON);
windows_link::link!("kernel32.dll" "system" fn LoadLibraryExW(lplibfilename : PCWSTR, hfile : HANDLE, dwflags : DWORD) -> HMODULE);
windows_link::link!("kernel32.dll" "system" fn LocalFree(hmem : HLOCAL) -> HLOCAL);
windows_link::link!("kernel32.dll" "system" fn LockFileEx(hfile : HANDLE, dwflags : DWORD, dwreserved : DWORD, nnumberofbytestolocklow : DWORD, nnumberofbytestolockhigh : DWORD, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("ntdll.dll" "system" fn NtCreateFile(filehandle : PHANDLE, desiredaccess : ACCESS_MASK, objectattributes : POBJECT_ATTRIBUTES, iostatusblock : PIO_STATUS_BLOCK, allocationsize : PLARGE_INTEGER, fileattributes : ULONG, shareaccess : ULONG, createdisposition : ULONG, createoptions : ULONG, eabuffer : PVOID, ealength : ULONG) -> NTSTATUS);
windows_link::link!("ntdll.dll" "system" fn NtSetInformationFile(filehandle : HANDLE, iostatusblock : PIO_STATUS_BLOCK, fileinformation : PVOID, length : ULONG, fileinformationclass : FILE_INFORMATION_CLASS) -> NTSTATUS);
windows_link::link!("user32.dll" "system" fn OpenClipboard(hwndnewowner : HWND) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn OpenProcess(dwdesiredaccess : DWORD, binherithandle : BOOL, dwprocessid : DWORD) -> HANDLE);
windows_link::link!("advapi32.dll" "system" fn OpenProcessToken(processhandle : HANDLE, desiredaccess : DWORD, tokenhandle : PHANDLE) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn OpenThreadToken(threadhandle : HANDLE, desiredaccess : DWORD, openasself : BOOL, tokenhandle : PHANDLE) -> BOOL);
windows_link::link!("user32.dll" "system" fn PostMessageW(hwnd : HWND, msg : UINT, wparam : WPARAM, lparam : LPARAM) -> BOOL);
windows_link::link!("user32.dll" "system" fn PostQuitMessage(nexitcode : i32));
windows_link::link!("kernel32.dll" "system" fn QueryFullProcessImageNameW(hprocess : HANDLE, dwflags : DWORD, lpexename : PWSTR, lpdwsize : PDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn ReadConsoleW(hconsoleinput : HANDLE, lpbuffer : LPVOID, nnumberofcharstoread : DWORD, lpnumberofcharsread : LPDWORD, pinputcontrol : PCONSOLE_READCONSOLE_CONTROL) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn ReadFile(hfile : HANDLE, lpbuffer : LPVOID, nnumberofbytestoread : DWORD, lpnumberofbytesread : LPDWORD, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn RegCloseKey(hkey : HKEY) -> LSTATUS);
windows_link::link!("advapi32.dll" "system" fn RegCreateKeyExW(hkey : HKEY, lpsubkey : PCWSTR, reserved : DWORD, lpclass : PCWSTR, dwoptions : DWORD, samdesired : REGSAM, lpsecurityattributes : LPSECURITY_ATTRIBUTES, phkresult : PHKEY, lpdwdisposition : LPDWORD) -> LSTATUS);
windows_link::link!("advapi32.dll" "system" fn RegDeleteValueW(hkey : HKEY, lpvaluename : PCWSTR) -> LSTATUS);
windows_link::link!("advapi32.dll" "system" fn RegQueryValueExW(hkey : HKEY, lpvaluename : PCWSTR, lpreserved : LPDWORD, lptype : LPDWORD, lpdata : LPBYTE, lpcbdata : LPDWORD) -> LSTATUS);
windows_link::link!("advapi32.dll" "system" fn RegSetValueExW(hkey : HKEY, lpvaluename : PCWSTR, reserved : DWORD, dwtype : DWORD, lpdata : *const BYTE, cbdata : DWORD) -> LSTATUS);
windows_link::link!("user32.dll" "system" fn RegisterClassExW(param0 : *const WNDCLASSEXW) -> ATOM);
windows_link::link!("advapi32.dll" "system" fn RevertToSelf() -> BOOL);
windows_link::link!("ntdll.dll" "system" fn RtlNtStatusToDosError(status : NTSTATUS) -> ULONG);
windows_link::link!("shell32.dll" "system" fn SHGetFolderPathW(hwnd : HWND, csidl : i32, htoken : HANDLE, dwflags : DWORD, pszpath : PWSTR) -> HRESULT);
windows_link::link!("gdi32.dll" "system" fn SelectObject(hdc : HDC, h : HGDIOBJ) -> HGDIOBJ);
windows_link::link!("user32.dll" "system" fn SendMessageTimeoutW(hwnd : HWND, msg : UINT, wparam : WPARAM, lparam : LPARAM, fuflags : UINT, utimeout : UINT, lpdwresult : PDWORD_PTR) -> LRESULT);
windows_link::link!("user32.dll" "system" fn SendMessageW(hwnd : HWND, msg : UINT, wparam : WPARAM, lparam : LPARAM) -> LRESULT);
windows_link::link!("gdi32.dll" "system" fn SetBkMode(hdc : HDC, mode : i32) -> i32);
windows_link::link!("gdi32.dll" "system" fn SetBrushOrgEx(hdc : HDC, x : i32, y : i32, lppt : LPPOINT) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetConsoleCtrlHandler(handlerroutine : PHANDLER_ROUTINE, add : BOOL) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetConsoleMode(hconsolehandle : HANDLE, dwmode : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetDefaultDllDirectories(directoryflags : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetEvent(hevent : HANDLE) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetFileInformationByHandle(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetFileTime(hfile : HANDLE, lpcreationtime : *const FILETIME, lplastaccesstime : *const FILETIME, lplastwritetime : *const FILETIME) -> BOOL);
windows_link::link!("user32.dll" "system" fn SetFocus(hwnd : HWND) -> HWND);
windows_link::link!("kernel32.dll" "system" fn SetHandleInformation(hobject : HANDLE, dwmask : DWORD, dwflags : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetInformationJobObject(hjob : HANDLE, jobobjectinformationclass : JOBOBJECTINFOCLASS, lpjobobjectinformation : LPVOID, cbjobobjectinformationlength : DWORD) -> BOOL);
windows_link::link!("user32.dll" "system" fn SetProcessDpiAwarenessContext(value : DPI_AWARENESS_CONTEXT) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn SetStdHandle(nstdhandle : DWORD, hhandle : HANDLE) -> BOOL);
windows_link::link!("gdi32.dll" "system" fn SetStretchBltMode(hdc : HDC, mode : i32) -> i32);
windows_link::link!("gdi32.dll" "system" fn SetTextColor(hdc : HDC, color : COLORREF) -> COLORREF);
windows_link::link!("advapi32.dll" "system" fn SetTokenInformation(tokenhandle : HANDLE, tokeninformationclass : TOKEN_INFORMATION_CLASS, tokeninformation : LPVOID, tokeninformationlength : DWORD) -> BOOL);
#[cfg(target_arch = "x86")]
windows_link::link!("user32.dll" "system" "SetWindowLongW" fn SetWindowLongPtrW(hwnd : HWND, nindex : i32, dwnewlong : LONG) -> LONG);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_link::link!("user32.dll" "system" fn SetWindowLongPtrW(hwnd : HWND, nindex : i32, dwnewlong : LONG_PTR) -> LONG_PTR);
windows_link::link!("user32.dll" "system" fn SetWindowPos(hwnd : HWND, hwndinsertafter : HWND, x : i32, y : i32, cx : i32, cy : i32, uflags : UINT) -> BOOL);
windows_link::link!("user32.dll" "system" fn SetWindowTextW(hwnd : HWND, lpstring : PCWSTR) -> BOOL);
windows_link::link!("user32.dll" "system" fn ShowWindow(hwnd : HWND, ncmdshow : i32) -> BOOL);
windows_link::link!("gdi32.dll" "system" fn StretchDIBits(hdc : HDC, xdest : i32, ydest : i32, destwidth : i32, destheight : i32, xsrc : i32, ysrc : i32, srcwidth : i32, srcheight : i32, lpbits : *const core::ffi::c_void, lpbmi : *const BITMAPINFO, iusage : UINT, rop : DWORD) -> i32);
windows_link::link!("user32.dll" "system" fn SystemParametersInfoForDpi(uiaction : UINT, uiparam : UINT, pvparam : PVOID, fwinini : UINT, dpi : UINT) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn TerminateProcess(hprocess : HANDLE, uexitcode : UINT) -> BOOL);
windows_link::link!("user32.dll" "system" fn TranslateMessage(lpmsg : *const MSG) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn UpdateProcThreadAttribute(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST, dwflags : DWORD, attribute : DWORD_PTR, lpvalue : PVOID, cbsize : SIZE_T, lppreviousvalue : PVOID, lpreturnsize : PSIZE_T) -> BOOL);
windows_link::link!("user32.dll" "system" fn UpdateWindow(hwnd : HWND) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn WaitForMultipleObjects(ncount : DWORD, lphandles : *const HANDLE, bwaitall : BOOL, dwmilliseconds : DWORD) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn WaitForSingleObject(hhandle : HANDLE, dwmilliseconds : DWORD) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn WaitNamedPipeW(lpnamedpipename : PCWSTR, ntimeout : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn WriteConsoleW(hconsoleoutput : HANDLE, lpbuffer : *const core::ffi::c_void, nnumberofcharstowrite : DWORD, lpnumberofcharswritten : LPDWORD, lpreserved : LPVOID) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn WriteFile(hfile : HANDLE, lpbuffer : LPCVOID, nnumberofbytestowrite : DWORD, lpnumberofbyteswritten : LPDWORD, lpoverlapped : LPOVERLAPPED) -> BOOL);
pub type ACCESS_MASK = u32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACE_HEADER {
    pub AceType: BYTE,
    pub AceFlags: BYTE,
    pub AceSize: WORD,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACL {
    pub AclRevision: BYTE,
    pub Sbz1: BYTE,
    pub AclSize: WORD,
    pub AceCount: WORD,
    pub Sbz2: WORD,
}
pub type ATOM = u16;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BITMAPINFO {
    pub bmiHeader: BITMAPINFOHEADER,
    pub bmiColors: [RGBQUAD; 1],
}
impl Default for BITMAPINFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BITMAPINFOHEADER {
    pub biSize: DWORD,
    pub biWidth: LONG,
    pub biHeight: LONG,
    pub biPlanes: WORD,
    pub biBitCount: WORD,
    pub biCompression: DWORD,
    pub biSizeImage: DWORD,
    pub biXPelsPerMeter: LONG,
    pub biYPelsPerMeter: LONG,
    pub biClrUsed: DWORD,
    pub biClrImportant: DWORD,
}
pub const BI_RGB: i32 = 0;
pub const BM_CLICK: i32 = 245;
pub type BOOL = i32;
pub type BOOLEAN = u8;
pub const BS_PUSHBUTTON: i32 = 0;
pub type BYTE = u8;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BY_HANDLE_FILE_INFORMATION {
    pub dwFileAttributes: DWORD,
    pub ftCreationTime: FILETIME,
    pub ftLastAccessTime: FILETIME,
    pub ftLastWriteTime: FILETIME,
    pub dwVolumeSerialNumber: DWORD,
    pub nFileSizeHigh: DWORD,
    pub nFileSizeLow: DWORD,
    pub nNumberOfLinks: DWORD,
    pub nFileIndexHigh: DWORD,
    pub nFileIndexLow: DWORD,
}
pub type CCHAR = i8;
pub const CF_HDROP: i32 = 15;
pub type COLORREF = u32;
pub const COLOR_3DFACE: i32 = 15;
pub const COLOR_APPWORKSPACE: i32 = 12;
pub const COLOR_GRAYTEXT: i32 = 17;
pub const COLOR_WINDOW: i32 = 5;
pub const COLOR_WINDOWTEXT: i32 = 8;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CONSOLE_READCONSOLE_CONTROL {
    pub nLength: ULONG,
    pub nInitialChars: ULONG,
    pub dwCtrlWakeupMask: ULONG,
    pub dwControlKeyState: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CONSOLE_SCREEN_BUFFER_INFO {
    pub dwSize: COORD,
    pub dwCursorPosition: COORD,
    pub wAttributes: WORD,
    pub srWindow: SMALL_RECT,
    pub dwMaximumWindowSize: COORD,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct COORD {
    pub X: SHORT,
    pub Y: SHORT,
}
pub const CREATE_BREAKAWAY_FROM_JOB: i32 = 16777216;
pub const CREATE_NEW_PROCESS_GROUP: i32 = 512;
pub const CREATE_NO_WINDOW: i32 = 134217728;
pub const CREATE_UNICODE_ENVIRONMENT: i32 = 1024;
pub const CSIDL_DESKTOPDIRECTORY: i32 = 16;
pub const CSIDL_LOCAL_APPDATA: i32 = 28;
pub const CSTR_EQUAL: i32 = 2;
pub const CS_HREDRAW: i32 = 2;
pub const CS_VREDRAW: i32 = 1;
pub const CTRL_BREAK_EVENT: i32 = 1;
pub const CTRL_CLOSE_EVENT: i32 = 2;
pub const CTRL_C_EVENT: i32 = 0;
pub const CW_USEDEFAULT: i32 = -2147483648;
pub const DELETE: i32 = 65536;
pub const DETACHED_PROCESS: i32 = 8;
pub const DIB_RGB_COLORS: i32 = 0;
pub const DISABLE_NEWLINE_AUTO_RETURN: i32 = 8;
pub type DPI_AWARENESS_CONTEXT = *mut DPI_AWARENESS_CONTEXT__;
pub const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: DPI_AWARENESS_CONTEXT = -4 as _;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DPI_AWARENESS_CONTEXT__ {
    pub unused: i32,
}
pub const DT_CALCRECT: i32 = 1024;
pub const DT_CENTER: i32 = 1;
pub const DT_NOPREFIX: i32 = 2048;
pub const DT_WORDBREAK: i32 = 16;
pub type DWORD = u32;
pub type DWORD_PTR = usize;
pub const ENABLE_ECHO_INPUT: i32 = 4;
pub const ENABLE_EXTENDED_FLAGS: i32 = 128;
pub const ENABLE_LINE_INPUT: i32 = 2;
pub const ENABLE_MOUSE_INPUT: i32 = 16;
pub const ENABLE_PROCESSED_INPUT: i32 = 1;
pub const ENABLE_PROCESSED_OUTPUT: i32 = 1;
pub const ENABLE_VIRTUAL_TERMINAL_INPUT: i32 = 512;
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: i32 = 4;
pub const ERROR_ACCESS_DENIED: i32 = 5;
pub const ERROR_ALREADY_EXISTS: i32 = 183;
pub const ERROR_BAD_NETPATH: i32 = 53;
pub const ERROR_BAD_PATHNAME: i32 = 161;
pub const ERROR_BROKEN_PIPE: i32 = 109;
pub const ERROR_BUSY: i32 = 170;
pub const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;
pub const ERROR_CANT_ACCESS_FILE: i32 = 1920;
pub const ERROR_DELETE_PENDING: i32 = 303;
pub const ERROR_DIRECTORY: i32 = 267;
pub const ERROR_DIR_NOT_EMPTY: i32 = 145;
pub const ERROR_DISK_FULL: i32 = 112;
pub const ERROR_DISK_QUOTA_EXCEEDED: i32 = 1295;
pub const ERROR_FILENAME_EXCED_RANGE: i32 = 206;
pub const ERROR_FILE_EXISTS: i32 = 80;
pub const ERROR_FILE_NOT_FOUND: i32 = 2;
pub const ERROR_FILE_TOO_LARGE: i32 = 223;
pub const ERROR_HANDLE_DISK_FULL: i32 = 39;
pub const ERROR_HANDLE_EOF: i32 = 38;
pub const ERROR_INVALID_DRIVE: i32 = 15;
pub const ERROR_INVALID_FUNCTION: i32 = 1;
pub const ERROR_INVALID_NAME: i32 = 123;
pub const ERROR_INVALID_PARAMETER: i32 = 87;
pub const ERROR_IO_PENDING: i32 = 997;
pub const ERROR_LOCK_VIOLATION: i32 = 33;
pub const ERROR_MORE_DATA: i32 = 234;
pub const ERROR_NEGATIVE_SEEK: i32 = 131;
pub const ERROR_NETWORK_ACCESS_DENIED: i32 = 65;
pub const ERROR_NOT_ENOUGH_MEMORY: i32 = 8;
pub const ERROR_NOT_SAME_DEVICE: i32 = 17;
pub const ERROR_NOT_SUPPORTED: i32 = 50;
pub const ERROR_NO_DATA: i32 = 232;
pub const ERROR_NO_MORE_FILES: i32 = 18;
pub const ERROR_NO_SYSTEM_RESOURCES: i32 = 1450;
pub const ERROR_OPERATION_ABORTED: i32 = 995;
pub const ERROR_OUTOFMEMORY: i32 = 14;
pub const ERROR_PATH_NOT_FOUND: i32 = 3;
pub const ERROR_PIPE_BUSY: i32 = 231;
pub const ERROR_PIPE_CONNECTED: i32 = 535;
pub const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
pub const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
pub const ERROR_REPARSE_TAG_INVALID: i32 = 4393;
pub const ERROR_SHARING_VIOLATION: i32 = 32;
pub const ERROR_STOPPED_ON_SYMLINK: i32 = 681;
pub const ERROR_SUCCESS: i32 = 0;
pub const ERROR_TOO_MANY_OPEN_FILES: i32 = 4;
pub const ERROR_USER_MAPPED_FILE: i32 = 1224;
pub const ERROR_VIRUS_DELETED: i32 = 226;
pub const ERROR_VIRUS_INFECTED: i32 = 225;
pub const ERROR_WRITE_PROTECT: i32 = 19;
pub const ES_AUTOVSCROLL: i32 = 64;
pub const ES_MULTILINE: i32 = 4;
pub const ES_READONLY: i32 = 2048;
pub const EXTENDED_STARTUPINFO_PRESENT: i32 = 524288;
#[cfg(target_arch = "x86")]
pub type FARPROC = Option<unsafe extern "system" fn() -> i32>;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type FARPROC = Option<unsafe extern "system" fn() -> INT_PTR>;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}
pub const FILE_ADD_FILE: i32 = 2;
pub const FILE_ADD_SUBDIRECTORY: i32 = 4;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_ALLOCATED_RANGE_BUFFER {
    pub FileOffset: LARGE_INTEGER,
    pub Length: LARGE_INTEGER,
}
impl Default for FILE_ALLOCATED_RANGE_BUFFER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_ATTRIBUTE_DEVICE: i32 = 64;
pub const FILE_ATTRIBUTE_DIRECTORY: i32 = 16;
pub const FILE_ATTRIBUTE_NORMAL: i32 = 128;
pub const FILE_ATTRIBUTE_OFFLINE: i32 = 4096;
pub const FILE_ATTRIBUTE_READONLY: i32 = 1;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: i32 = 4194304;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: i32 = 262144;
pub const FILE_ATTRIBUTE_REPARSE_POINT: i32 = 1024;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_ATTRIBUTE_TAG_INFO {
    pub FileAttributes: DWORD,
    pub ReparseTag: DWORD,
}
pub const FILE_CREATE: i32 = 2;
pub const FILE_DIRECTORY_FILE: i32 = 1;
pub const FILE_DISPOSITION_FLAG_DELETE: i32 = 1;
pub const FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: i32 = 16;
pub const FILE_DISPOSITION_FLAG_POSIX_SEMANTICS: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_DISPOSITION_INFO {
    pub DeleteFile: BOOLEAN,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_DISPOSITION_INFO_EX {
    pub Flags: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_END_OF_FILE_INFO {
    pub EndOfFile: LARGE_INTEGER,
}
impl Default for FILE_END_OF_FILE_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_FLAG_BACKUP_SEMANTICS: i32 = 33554432;
pub const FILE_FLAG_DELETE_ON_CLOSE: i32 = 67108864;
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: i32 = 524288;
pub const FILE_FLAG_OPEN_NO_RECALL: i32 = 1048576;
pub const FILE_FLAG_OVERLAPPED: i32 = 1073741824;
pub const FILE_GENERIC_READ: i32 = 1179785;
pub const FILE_GENERIC_WRITE: i32 = 1179926;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_ID_BOTH_DIR_INFO {
    pub NextEntryOffset: DWORD,
    pub FileIndex: DWORD,
    pub CreationTime: LARGE_INTEGER,
    pub LastAccessTime: LARGE_INTEGER,
    pub LastWriteTime: LARGE_INTEGER,
    pub ChangeTime: LARGE_INTEGER,
    pub EndOfFile: LARGE_INTEGER,
    pub AllocationSize: LARGE_INTEGER,
    pub FileAttributes: DWORD,
    pub FileNameLength: DWORD,
    pub EaSize: DWORD,
    pub ShortNameLength: CCHAR,
    pub ShortName: [WCHAR; 12],
    pub FileId: LARGE_INTEGER,
    pub FileName: [WCHAR; 1],
}
impl Default for FILE_ID_BOTH_DIR_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type FILE_INFORMATION_CLASS = i32;
pub type FILE_INFO_BY_HANDLE_CLASS = i32;
pub const FILE_LIST_DIRECTORY: i32 = 1;
pub const FILE_NAME_NORMALIZED: i32 = 0;
pub const FILE_NON_DIRECTORY_FILE: i32 = 64;
pub const FILE_OPEN: i32 = 1;
pub const FILE_OPEN_BY_FILE_ID: i32 = 8192;
pub const FILE_OPEN_NO_RECALL: i32 = 4194304;
pub const FILE_OPEN_REPARSE_POINT: i32 = 2097152;
pub const FILE_READ_ATTRIBUTES: i32 = 128;
pub const FILE_RENAME_FLAG_POSIX_SEMANTICS: i32 = 2;
pub const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_RENAME_INFO {
    pub Anonymous: FILE_RENAME_INFO_0,
    pub RootDirectory: HANDLE,
    pub FileNameLength: DWORD,
    pub FileName: [WCHAR; 1],
}
impl Default for FILE_RENAME_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union FILE_RENAME_INFO_0 {
    pub ReplaceIfExists: BOOLEAN,
    pub Flags: DWORD,
}
impl Default for FILE_RENAME_INFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_SHARE_DELETE: i32 = 4;
pub const FILE_SHARE_READ: i32 = 1;
pub const FILE_SHARE_WRITE: i32 = 2;
pub const FILE_SYNCHRONOUS_IO_NONALERT: i32 = 32;
pub const FILE_TRAVERSE: i32 = 32;
pub const FILE_TYPE_DISK: i32 = 1;
pub const FILE_TYPE_PIPE: i32 = 3;
pub const FILE_WRITE_ATTRIBUTES: i32 = 256;
pub const FSCTL_QUERY_ALLOCATED_RANGES: i32 = 606415;
pub const FSCTL_SET_SPARSE: i32 = 590020;
pub const FileAttributeTagInfo: FILE_INFO_BY_HANDLE_CLASS = 9;
pub const FileDispositionInfo: FILE_INFO_BY_HANDLE_CLASS = 4;
pub const FileDispositionInfoEx: FILE_INFO_BY_HANDLE_CLASS = 21;
pub const FileEndOfFileInfo: FILE_INFO_BY_HANDLE_CLASS = 6;
pub const FileIdBothDirectoryInfo: FILE_INFO_BY_HANDLE_CLASS = 10;
pub const FileRenameInfo: FILE_INFO_BY_HANDLE_CLASS = 3;
pub const FileRenameInfoEx: FILE_INFO_BY_HANDLE_CLASS = 22;
pub const GENERIC_READ: u32 = 2147483648;
pub const GENERIC_WRITE: i32 = 1073741824;
pub const GWLP_USERDATA: i32 = -21;
pub const HALFTONE: i32 = 4;
pub type HANDLE = *mut core::ffi::c_void;
pub const HANDLE_FLAG_INHERIT: i32 = 1;
pub type HBRUSH = *mut HBRUSH__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HBRUSH__ {
    pub unused: i32,
}
pub type HCURSOR = *mut HICON__;
pub type HDC = *mut HDC__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HDC__ {
    pub unused: i32,
}
pub type HDROP = *mut HDROP__;
#[repr(C, packed(1))]
#[cfg(target_arch = "x86")]
#[derive(Clone, Copy, Default)]
pub struct HDROP__ {
    pub unused: i32,
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Default)]
pub struct HDROP__ {
    pub unused: i32,
}
pub type HFONT = *mut HFONT__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HFONT__ {
    pub unused: i32,
}
pub type HGDIOBJ = *mut core::ffi::c_void;
pub type HICON = *mut HICON__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HICON__ {
    pub unused: i32,
}
pub type HINSTANCE = *mut HINSTANCE__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HINSTANCE__ {
    pub unused: i32,
}
pub type HKEY = *mut HKEY__;
pub const HKEY_CURRENT_USER: HKEY = -2147483647 as _;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HKEY__ {
    pub unused: i32,
}
pub type HLOCAL = *mut core::ffi::c_void;
pub type HMENU = *mut HMENU__;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HMENU__ {
    pub unused: i32,
}
pub type HMODULE = *mut HINSTANCE__;
pub type HRESULT = i32;
pub type HWND = *mut HWND__;
pub const HWND_BROADCAST: HWND = 65535 as _;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HWND__ {
    pub unused: i32,
}
pub const IDC_ARROW: PCWSTR = 32512 as _;
pub const IDI_APPLICATION: PCWSTR = 32512 as _;
pub const INFINITE: u32 = 4294967295;
pub type INT_PTR = isize;
pub const INVALID_HANDLE_VALUE: HANDLE = -1 as _;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IO_COUNTERS {
    pub ReadOperationCount: ULONGLONG,
    pub WriteOperationCount: ULONGLONG,
    pub OtherOperationCount: ULONGLONG,
    pub ReadTransferCount: ULONGLONG,
    pub WriteTransferCount: ULONGLONG,
    pub OtherTransferCount: ULONGLONG,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IO_STATUS_BLOCK {
    pub Anonymous: IO_STATUS_BLOCK_0,
    pub Information: ULONG_PTR,
}
impl Default for IO_STATUS_BLOCK {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IO_STATUS_BLOCK_0 {
    pub Status: NTSTATUS,
    pub Pointer: PVOID,
}
impl Default for IO_STATUS_BLOCK_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type JOBOBJECTINFOCLASS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub PerProcessUserTimeLimit: LARGE_INTEGER,
    pub PerJobUserTimeLimit: LARGE_INTEGER,
    pub LimitFlags: DWORD,
    pub MinimumWorkingSetSize: SIZE_T,
    pub MaximumWorkingSetSize: SIZE_T,
    pub ActiveProcessLimit: DWORD,
    pub Affinity: ULONG_PTR,
    pub PriorityClass: DWORD,
    pub SchedulingClass: DWORD,
}
impl Default for JOBOBJECT_BASIC_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
    pub UIRestrictionsClass: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub IoInfo: IO_COUNTERS,
    pub ProcessMemoryLimit: SIZE_T,
    pub JobMemoryLimit: SIZE_T,
    pub PeakProcessMemoryUsed: SIZE_T,
    pub PeakJobMemoryUsed: SIZE_T,
}
impl Default for JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: i32 = 8;
pub const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: i32 = 1024;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: i32 = 8192;
pub const JOB_OBJECT_UILIMIT_DESKTOP: i32 = 64;
pub const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: i32 = 16;
pub const JOB_OBJECT_UILIMIT_EXITWINDOWS: i32 = 128;
pub const JOB_OBJECT_UILIMIT_GLOBALATOMS: i32 = 32;
pub const JOB_OBJECT_UILIMIT_HANDLES: i32 = 1;
pub const JOB_OBJECT_UILIMIT_READCLIPBOARD: i32 = 2;
pub const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: i32 = 8;
pub const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: i32 = 4;
pub const JobObjectBasicUIRestrictions: JOBOBJECTINFOCLASS = 4;
pub const JobObjectExtendedLimitInformation: JOBOBJECTINFOCLASS = 9;
pub const KEY_QUERY_VALUE: i32 = 1;
pub const KEY_SET_VALUE: i32 = 2;
pub const LABEL_SECURITY_INFORMATION: i32 = 16;
#[repr(C)]
#[derive(Clone, Copy)]
pub union LARGE_INTEGER {
    pub Anonymous: LARGE_INTEGER_0,
    pub u: LARGE_INTEGER_1,
    pub QuadPart: LONGLONG,
}
impl Default for LARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: i32 = 2048;
pub const LOCKFILE_EXCLUSIVE_LOCK: i32 = 2;
pub const LOCKFILE_FAIL_IMMEDIATELY: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LOGFONTW {
    pub lfHeight: LONG,
    pub lfWidth: LONG,
    pub lfEscapement: LONG,
    pub lfOrientation: LONG,
    pub lfWeight: LONG,
    pub lfItalic: BYTE,
    pub lfUnderline: BYTE,
    pub lfStrikeOut: BYTE,
    pub lfCharSet: BYTE,
    pub lfOutPrecision: BYTE,
    pub lfClipPrecision: BYTE,
    pub lfQuality: BYTE,
    pub lfPitchAndFamily: BYTE,
    pub lfFaceName: [WCHAR; 32],
}
impl Default for LOGFONTW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LONG_PTR = isize;
pub type LPARAM = isize;
pub type LPBYTE = *mut u8;
pub type LPBY_HANDLE_FILE_INFORMATION = *mut BY_HANDLE_FILE_INFORMATION;
pub type LPCVOID = *const core::ffi::c_void;
pub type LPCWCH = *const u16;
pub type LPDWORD = *mut u32;
pub type LPFILETIME = *mut FILETIME;
pub type LPHANDLE = *mut *mut core::ffi::c_void;
pub type LPMSG = *mut MSG;
pub type LPOVERLAPPED = *mut OVERLAPPED;
pub type LPPAINTSTRUCT = *mut PAINTSTRUCT;
pub type LPPOINT = *mut POINT;
pub type LPPROCESS_INFORMATION = *mut PROCESS_INFORMATION;
pub type LPPROC_THREAD_ATTRIBUTE_LIST = *mut _PROC_THREAD_ATTRIBUTE_LIST;
pub type LPRECT = *mut RECT;
pub type LPSECURITY_ATTRIBUTES = *mut SECURITY_ATTRIBUTES;
pub type LPSTARTUPINFOW = *mut STARTUPINFOW;
pub type LPVOID = *mut core::ffi::c_void;
pub type LRESULT = isize;
pub type LSTATUS = i32;
pub const MAX_COMPUTERNAME_LENGTH: i32 = 15;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MINMAXINFO {
    pub ptReserved: POINT,
    pub ptMaxSize: POINT,
    pub ptMaxPosition: POINT,
    pub ptMinTrackSize: POINT,
    pub ptMaxTrackSize: POINT,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: DWORD,
    pub pt: POINT,
}
impl Default for MSG {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NONCLIENTMETRICSW {
    pub cbSize: UINT,
    pub iBorderWidth: i32,
    pub iScrollWidth: i32,
    pub iScrollHeight: i32,
    pub iCaptionWidth: i32,
    pub iCaptionHeight: i32,
    pub lfCaptionFont: LOGFONTW,
    pub iSmCaptionWidth: i32,
    pub iSmCaptionHeight: i32,
    pub lfSmCaptionFont: LOGFONTW,
    pub iMenuWidth: i32,
    pub iMenuHeight: i32,
    pub lfMenuFont: LOGFONTW,
    pub lfStatusFont: LOGFONTW,
    pub lfMessageFont: LOGFONTW,
    pub iPaddedBorderWidth: i32,
}
pub type NTSTATUS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: ULONG,
    pub RootDirectory: HANDLE,
    pub ObjectName: PUNICODE_STRING,
    pub Attributes: ULONG,
    pub SecurityDescriptor: PVOID,
    pub SecurityQualityOfService: PVOID,
}
impl Default for OBJECT_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const OBJ_CASE_INSENSITIVE: i32 = 64;
pub const OPEN_EXISTING: i32 = 3;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OVERLAPPED {
    pub Internal: ULONG_PTR,
    pub InternalHigh: ULONG_PTR,
    pub Anonymous: OVERLAPPED_0,
    pub hEvent: HANDLE,
}
impl Default for OVERLAPPED {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union OVERLAPPED_0 {
    pub Anonymous: OVERLAPPED_0_0,
    pub Pointer: PVOID,
}
impl Default for OVERLAPPED_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OVERLAPPED_0_0 {
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
}
pub const OWNER_SECURITY_INFORMATION: i32 = 1;
pub type PACL = *mut ACL;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub fErase: BOOL,
    pub rcPaint: RECT,
    pub fRestore: BOOL,
    pub fIncUpdate: BOOL,
    pub rgbReserved: [BYTE; 32],
}
impl Default for PAINTSTRUCT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type PCONSOLE_READCONSOLE_CONTROL = *mut CONSOLE_READCONSOLE_CONTROL;
pub type PCONSOLE_SCREEN_BUFFER_INFO = *mut CONSOLE_SCREEN_BUFFER_INFO;
pub type PCSTR = *const u8;
pub type PCWSTR = *const u16;
pub type PDWORD = *mut u32;
pub type PDWORD_PTR = *mut ULONG_PTR;
pub type PHANDLE = *mut *mut core::ffi::c_void;
pub type PHANDLER_ROUTINE = Option<unsafe extern "system" fn(ctrltype: DWORD) -> BOOL>;
pub type PHKEY = *mut *mut HKEY__;
pub type PIO_STATUS_BLOCK = *mut IO_STATUS_BLOCK;
pub const PIPE_ACCESS_DUPLEX: i32 = 3;
pub const PIPE_READMODE_BYTE: i32 = 0;
pub const PIPE_REJECT_REMOTE_CLIENTS: i32 = 8;
pub const PIPE_TYPE_BYTE: i32 = 0;
pub const PIPE_UNLIMITED_INSTANCES: i32 = 255;
pub const PIPE_WAIT: i32 = 0;
pub type PLARGE_INTEGER = *mut LARGE_INTEGER;
pub type POBJECT_ATTRIBUTES = *mut OBJECT_ATTRIBUTES;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct POINT {
    pub x: LONG,
    pub y: LONG,
}
pub const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: DWORD,
    pub dwThreadId: DWORD,
}
impl Default for PROCESS_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const PROCESS_QUERY_LIMITED_INFORMATION: i32 = 4096;
pub const PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY: i32 = 131086;
pub const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: i32 = 131074;
pub const PROC_THREAD_ATTRIBUTE_JOB_LIST: i32 = 131085;
pub type PSECURITY_DESCRIPTOR = *mut core::ffi::c_void;
pub type PSID = *mut core::ffi::c_void;
pub type PSIZE_T = *mut ULONG_PTR;
pub type PUCHAR = *mut u8;
pub type PULARGE_INTEGER = *mut ULARGE_INTEGER;
pub type PULONG = *mut u32;
pub type PUNICODE_STRING = *mut UNICODE_STRING;
pub type PVOID = *mut core::ffi::c_void;
pub type PWSTR = *mut u16;
pub const READ_CONTROL: i32 = 131072;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RECT {
    pub left: LONG,
    pub top: LONG,
    pub right: LONG,
    pub bottom: LONG,
}
pub type REGSAM = u32;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_OPTION_NON_VOLATILE: i32 = 0;
pub const REG_SZ: u32 = 1;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RGBQUAD {
    pub rgbBlue: BYTE,
    pub rgbGreen: BYTE,
    pub rgbRed: BYTE,
    pub rgbReserved: BYTE,
}
pub const SDDL_REVISION_1: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: LPVOID,
    pub bInheritHandle: BOOL,
}
impl Default for SECURITY_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const SECURITY_IDENTIFICATION: i32 = 65536;
pub type SECURITY_IMPERSONATION_LEVEL = i32;
pub type SECURITY_INFORMATION = u32;
pub const SECURITY_SQOS_PRESENT: i32 = 1048576;
pub const SE_GROUP_INTEGRITY: i32 = 32;
pub const SE_KERNEL_OBJECT: SE_OBJECT_TYPE = 6;
pub type SE_OBJECT_TYPE = i32;
pub type SHORT = i16;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: PSID,
    pub Attributes: DWORD,
}
impl Default for SID_AND_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SIZE_T = usize;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SMALL_RECT {
    pub Left: SHORT,
    pub Top: SHORT,
    pub Right: SHORT,
    pub Bottom: SHORT,
}
pub const SMTO_ABORTIFHUNG: i32 = 2;
pub const SPI_GETNONCLIENTMETRICS: i32 = 41;
pub const SRCCOPY: DWORD = 13369376;
pub const SS_CENTER: i32 = 1;
pub const SS_NOPREFIX: i32 = 128;
pub const STARTF_USESTDHANDLES: i32 = 256;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct STARTUPINFOEXW {
    pub StartupInfo: STARTUPINFOW,
    pub lpAttributeList: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Default for STARTUPINFOEXW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lpReserved: PWSTR,
    pub lpDesktop: PWSTR,
    pub lpTitle: PWSTR,
    pub dwX: DWORD,
    pub dwY: DWORD,
    pub dwXSize: DWORD,
    pub dwYSize: DWORD,
    pub dwXCountChars: DWORD,
    pub dwYCountChars: DWORD,
    pub dwFillAttribute: DWORD,
    pub dwFlags: DWORD,
    pub wShowWindow: WORD,
    pub cbReserved2: WORD,
    pub lpReserved2: LPBYTE,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}
impl Default for STARTUPINFOW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const STATUS_ACCESS_DENIED: NTSTATUS = 0xC0000022_u32 as _;
pub const STATUS_DELETE_PENDING: NTSTATUS = 0xC0000056_u32 as _;
pub const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC00000BA_u32 as _;
pub const STATUS_INVALID_DEVICE_REQUEST: NTSTATUS = 0xC0000010_u32 as _;
pub const STATUS_INVALID_INFO_CLASS: NTSTATUS = 0xC0000003_u32 as _;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000000D_u32 as _;
pub const STATUS_NAME_TOO_LONG: NTSTATUS = 0xC0000106_u32 as _;
pub const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC0000103_u32 as _;
pub const STATUS_NOT_IMPLEMENTED: NTSTATUS = 0xC0000002_u32 as _;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC00000BB_u32 as _;
pub const STATUS_REPARSE_POINT_NOT_RESOLVED: NTSTATUS = 0xC0000280_u32 as _;
pub const STATUS_SHARING_VIOLATION: NTSTATUS = 0xC0000043_u32 as _;
pub const STATUS_STOPPED_ON_SYMLINK: NTSTATUS = 0x8000002D_u32 as _;
pub const STD_ERROR_HANDLE: DWORD = 4294967284;
pub const STD_INPUT_HANDLE: DWORD = 4294967286;
pub const STD_OUTPUT_HANDLE: DWORD = 4294967285;
pub const SWP_NOACTIVATE: i32 = 16;
pub const SWP_NOMOVE: i32 = 2;
pub const SWP_NOZORDER: i32 = 4;
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNA: i32 = 8;
pub const SW_SHOWNORMAL: i32 = 1;
pub const SYNCHRONIZE: i32 = 1048576;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEM_MANDATORY_LABEL_ACE {
    pub Header: ACE_HEADER,
    pub Mask: ACCESS_MASK,
    pub SidStart: DWORD,
}
pub const SYSTEM_MANDATORY_LABEL_ACE_TYPE: i32 = 17;
pub const SYSTEM_MANDATORY_LABEL_NO_WRITE_UP: i32 = 1;
pub const SecurityAnonymous: SECURITY_IMPERSONATION_LEVEL = 0;
pub const TOKEN_ADJUST_DEFAULT: i32 = 128;
pub const TOKEN_ASSIGN_PRIMARY: i32 = 1;
pub const TOKEN_DUPLICATE: i32 = 2;
pub type TOKEN_ELEVATION_TYPE = i32;
pub type TOKEN_INFORMATION_CLASS = i32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TOKEN_MANDATORY_LABEL {
    pub Label: SID_AND_ATTRIBUTES,
}
pub const TOKEN_QUERY: i32 = 8;
pub type TOKEN_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}
pub const TRANSPARENT: i32 = 1;
pub const TokenElevationType: TOKEN_INFORMATION_CLASS = 18;
pub const TokenElevationTypeDefault: TOKEN_ELEVATION_TYPE = 1;
pub const TokenElevationTypeFull: TOKEN_ELEVATION_TYPE = 2;
pub const TokenElevationTypeLimited: TOKEN_ELEVATION_TYPE = 3;
pub const TokenIntegrityLevel: TOKEN_INFORMATION_CLASS = 25;
pub const TokenPrimary: TOKEN_TYPE = 1;
pub const TokenUser: TOKEN_INFORMATION_CLASS = 1;
pub type UINT = u32;
#[repr(C)]
#[derive(Clone, Copy)]
pub union ULARGE_INTEGER {
    pub Anonymous: ULARGE_INTEGER_0,
    pub u: ULARGE_INTEGER_1,
    pub QuadPart: ULONGLONG,
}
impl Default for ULARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ULARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ULARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: DWORD,
}
pub type ULONG = u32;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    pub Length: USHORT,
    pub MaximumLength: USHORT,
    pub Buffer: PWSTR,
}
impl Default for UNICODE_STRING {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type USHORT = u16;
pub const VK_CONTROL: i32 = 17;
pub const VK_LEFT: i32 = 37;
pub const VK_NEXT: i32 = 34;
pub const VK_PRIOR: i32 = 33;
pub const VK_RETURN: i32 = 13;
pub const VK_RIGHT: i32 = 39;
pub const VOLUME_NAME_DOS: i32 = 0;
pub const VOLUME_NAME_GUID: i32 = 1;
pub const WAIT_OBJECT_0: NTSTATUS = 0x0_u32 as _;
pub const WAIT_TIMEOUT: i32 = 258;
pub type WCHAR = u16;
pub const WM_APP: i32 = 32768;
pub const WM_CLOSE: i32 = 16;
pub const WM_COMMAND: i32 = 273;
pub const WM_CREATE: i32 = 1;
pub const WM_DESTROY: i32 = 2;
pub const WM_DPICHANGED: i32 = 736;
pub const WM_DROPFILES: i32 = 563;
pub const WM_GETMINMAXINFO: i32 = 36;
pub const WM_KEYDOWN: i32 = 256;
pub const WM_PAINT: i32 = 15;
pub const WM_PRINTCLIENT: i32 = 792;
pub const WM_SETFONT: i32 = 48;
pub const WM_SETTINGCHANGE: i32 = 26;
pub const WM_SIZE: i32 = 5;
pub const WM_SYSCOLORCHANGE: i32 = 21;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNDCLASSEXW {
    pub cbSize: UINT,
    pub style: UINT,
    pub lpfnWndProc: WNDPROC,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: PCWSTR,
    pub lpszClassName: PCWSTR,
    pub hIconSm: HICON,
}
impl Default for WNDCLASSEXW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type WNDPROC = Option<
    unsafe extern "system" fn(
        param0: HWND,
        param1: UINT,
        param2: WPARAM,
        param3: LPARAM,
    ) -> LRESULT,
>;
pub type WORD = u16;
pub type WPARAM = usize;
pub const WS_BORDER: i32 = 8388608;
pub const WS_CHILD: i32 = 1073741824;
pub const WS_CLIPCHILDREN: i32 = 33554432;
pub const WS_OVERLAPPEDWINDOW: i32 = 13565952;
pub const WS_TABSTOP: i32 = 65536;
pub const WS_VISIBLE: i32 = 268435456;
pub const WS_VSCROLL: i32 = 2097152;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct _PROC_THREAD_ATTRIBUTE_LIST(pub u8);
