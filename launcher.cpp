// UnlockAll launcher (Nuitka build only).
//
// Requires administrator privileges. If not elevated it relaunches itself via
// the "runas" verb; if that is denied it terminates. When elevated it extracts
// the embedded Nuitka executable (IDR_PAYLOAD, RCDATA) to a temp file, runs it
// with the same arguments, waits, then removes the temp file.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <string>
#include <vector>

#ifndef IDR_PAYLOAD
#define IDR_PAYLOAD 101
#endif

static bool is_elevated() {
    BOOL elevated = FALSE;
    HANDLE token = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION info;
        DWORD size = sizeof(info);
        if (GetTokenInformation(token, TokenElevation, &info, sizeof(info), &size))
            elevated = info.TokenIsElevated != 0;
        CloseHandle(token);
    }
    return elevated != FALSE;
}

static std::wstring module_path() {
    wchar_t buffer[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, buffer, MAX_PATH);
    return std::wstring(buffer, n);
}

// Everything after argv[0] on the original command line, trimmed of leading space.
static std::wstring forwarded_args() {
    std::wstring cmd = GetCommandLineW();
    size_t i = 0;
    if (!cmd.empty() && cmd[0] == L'"') {
        size_t close = cmd.find(L'"', 1);
        i = (close == std::wstring::npos) ? cmd.size() : close + 1;
    } else {
        size_t space = cmd.find(L' ');
        i = (space == std::wstring::npos) ? cmd.size() : space;
    }
    while (i < cmd.size() && cmd[i] == L' ') i++;
    return cmd.substr(i);
}

static int run_elevated_copy() {
    std::wstring self = module_path();
    std::wstring args = forwarded_args();
    HINSTANCE r = ShellExecuteW(NULL, L"runas", self.c_str(),
                                args.empty() ? NULL : args.c_str(),
                                NULL, SW_SHOWNORMAL);
    // <= 32 means failure or the user declined the UAC prompt.
    return ((INT_PTR)r > 32) ? 0 : 1;
}

static int run_payload() {
    HRSRC res = FindResourceW(NULL, MAKEINTRESOURCEW(IDR_PAYLOAD), RT_RCDATA);
    if (!res) return 2;
    DWORD size = SizeofResource(NULL, res);
    HGLOBAL handle = LoadResource(NULL, res);
    if (!handle || !size) return 2;
    void* data = LockResource(handle);
    if (!data) return 2;

    wchar_t temp_dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, temp_dir)) return 3;
    wchar_t temp_name[MAX_PATH];
    if (!GetTempFileNameW(temp_dir, L"UA_", 0, temp_name)) return 3;

    std::wstring payload = std::wstring(temp_name) + L".exe";
    DeleteFileW(temp_name); // drop the empty .tmp GetTempFileName made

    HANDLE file = CreateFileW(payload.c_str(), GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 3;
    DWORD written = 0;
    BOOL ok = WriteFile(file, data, size, &written, NULL);
    CloseHandle(file);
    if (!ok || written != size) {
        DeleteFileW(payload.c_str());
        return 3;
    }

    std::wstring args = forwarded_args();
    std::wstring cmdline = L"\"" + payload + L"\"";
    if (!args.empty()) cmdline += L" " + args;
    std::vector<wchar_t> line(cmdline.begin(), cmdline.end());
    line.push_back(L'\0');

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(payload.c_str(), line.data(), NULL, NULL, TRUE,
                        0, NULL, NULL, &si, &pi)) {
        DeleteFileW(payload.c_str());
        return 4;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    DeleteFileW(payload.c_str());
    return (int)code;
}

int wmain() {
    if (!is_elevated())
        return run_elevated_copy();
    return run_payload();
}
