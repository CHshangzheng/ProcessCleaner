// fastcore.cpp — 后台进程清理器的 C++ 加速核心（导出为 fastcore.dll）
//
// 只做纯本地计算，不含任何联网、不加载驱动：
//   1) fc_enum_processes  一次工具帮助快照枚举全部进程（pid/名称/路径/工作集），
//      比 psutil 逐进程调用快一个数量级；
//   2) fc_trim_working_sets 批量回收所有可访问进程的工作集；
//   3) fc_dir_size        递归统计目录占用字节；
//   4) fc_delete_tree     递归删除目录（自动清只读属性），返回删除的文件数。
//
// 全部使用公开 Win32 API，失败如实返回错误码，不绕过系统权限。

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")

extern "C" {

// 枚举进程：输出每行 "pid\tname\texe\tworkingSet\n"（UTF-16）。
// 返回写入的进程条数；out 不够时尽量写入并返回实际条数。
__declspec(dllexport) int fc_enum_processes(wchar_t* out, int out_chars) {
    if (!out || out_chars <= 0) return 0;
    out[0] = L'\0';

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);

    int count = 0;
    int used = 0;
    std::wstring buf;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;

            std::wstring exe;
            unsigned long long ws = 0;
            unsigned long long cpu100ns = 0;

            HANDLE h = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                FALSE, pe.th32ProcessID);
            if (h) {
                WCHAR path[MAX_PATH * 2];
                DWORD pathLen = (DWORD)(sizeof(path) / sizeof(path[0]));
                if (QueryFullProcessImageNameW(h, 0, path, &pathLen)) {
                    exe.assign(path, pathLen);
                }
                PROCESS_MEMORY_COUNTERS_EX pmc;
                ZeroMemory(&pmc, sizeof(pmc));
                pmc.cb = sizeof(pmc);
                if (GetProcessMemoryInfo(h, (PROCESS_MEMORY_COUNTERS*)&pmc,
                                         sizeof(pmc)) ||
                    GetProcessMemoryInfo(h, (PROCESS_MEMORY_COUNTERS*)&pmc,
                                         sizeof(PROCESS_MEMORY_COUNTERS))) {
                    ws = (unsigned long long)pmc.WorkingSetSize;
                }
                FILETIME c, e, k, u;
                if (GetProcessTimes(h, &c, &e, &k, &u)) {
                    ULARGE_INTEGER kk, uu;
                    kk.LowPart = k.dwLowDateTime; kk.HighPart = k.dwHighDateTime;
                    uu.LowPart = u.dwLowDateTime; uu.HighPart = u.dwHighDateTime;
                    cpu100ns = kk.QuadPart + uu.QuadPart;
                }
                CloseHandle(h);
            }

            buf.assign(std::to_wstring(pe.th32ProcessID));
            buf.push_back(L'\t');
            buf.append(pe.szExeFile);
            buf.push_back(L'\t');
            buf.append(exe);
            buf.push_back(L'\t');
            buf.append(std::to_wstring(ws));
            buf.push_back(L'\t');
            buf.append(std::to_wstring(cpu100ns));
            buf.push_back(L'\n');

            if (used + (int)buf.size() >= out_chars) break;
            wmemcpy(out + used, buf.c_str(), buf.size());
            used += (int)buf.size();
            out[used] = L'\0';
            ++count;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}

// 批量回收工作集：对所有能打开的进程调用 EmptyWorkingSet。
// 返回成功数。
__declspec(dllexport) int fc_trim_working_sets() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    int ok = 0;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            HANDLE h = OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, FALSE,
                pe.th32ProcessID);
            if (!h) {
                h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
                                FALSE, pe.th32ProcessID);
            }
            if (h) {
                if (EmptyWorkingSet(h)) ++ok;
                CloseHandle(h);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return ok;
}

static unsigned long long dir_size_impl(const std::wstring& dir, int depth) {
    if (depth > 32) return 0;
    unsigned long long total = 0;
    WIN32_FIND_DATAW fd;
    std::wstring pattern = dir + L"\\*";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // 不跟符号链接
            total += dir_size_impl(full, depth + 1);
        } else {
            total += (unsigned long long)fd.nFileSizeLow +
                     ((unsigned long long)fd.nFileSizeHigh << 32);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}

// 递归统计目录字节数（不跟随符号链接/junction）。
__declspec(dllexport) long long fc_dir_size(const wchar_t* path) {
    if (!path) return 0;
    return (long long)dir_size_impl(path, 0);
}

static int delete_tree_impl(std::wstring dir, int depth, int* failed) {
    if (depth > 32) return 0;
    int removed = 0;
    WIN32_FIND_DATAW fd;
    std::wstring pattern = dir + L"\\*";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                // 重解析点：只删链接本身，不进入目标。
                RemoveDirectoryW(full.c_str());
                continue;
            }
            removed += delete_tree_impl(full, depth + 1, failed);
            if (!RemoveDirectoryW(full.c_str())) {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!RemoveDirectoryW(full.c_str())) ++(*failed);
            }
        } else {
            SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(full.c_str())) {
                ++removed;
            } else {
                ++(*failed);
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return removed;
}

// 递归删除整个目录；返回删除的文件条目数，failed 输出失败条目数。
__declspec(dllexport) int fc_delete_tree(const wchar_t* path, int* failed) {
    if (!path) return -1;
    int fail = 0;
    int removed = delete_tree_impl(path, 0, &fail);
    if (!RemoveDirectoryW(path)) {
        SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
        if (!RemoveDirectoryW(path)) ++fail;
    }
    if (failed) *failed = fail;
    return removed;
}

// 快速统计一组目录的总占用；paths 为 '\0' 分隔、双 '\0' 结束的宽字符数组。
__declspec(dllexport) long long fc_multi_dir_size(const wchar_t* paths) {
    if (!paths) return 0;
    long long total = 0;
    const wchar_t* p = paths;
    while (*p) {
        total += (long long)dir_size_impl(p, 0);
        p += wcslen(p) + 1;
    }
    return total;
}

}  // extern "C"

BOOL APIENTRY DllMain(HANDLE, DWORD, LPVOID) { return TRUE; }
