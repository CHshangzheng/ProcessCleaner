// fastcore.cpp — 后台进程清理器的 C++ 加速核心（导出为 fastcore.dll）
//
// 纯本地 Win32 API，不联网、不加载驱动、不装服务、不绕过系统权限。
// 导出：
//   1) fc_enum_processes      枚举进程（pid/name/exe/workingSet/cpu100ns）
//   2) fc_trim_working_sets   批量回收工作集，支持保护进程名名单
//   3) fc_dir_size            递归统计目录字节，失败计数
//   4) fc_delete_tree         递归删除目录，失败计数
//   5) fc_multi_dir_size      一次统计多个目录，失败计数
//
// 长路径统一在 C++ 内加 \\?\ 前缀；不跟随符号链接/junction。
// C++ 只保留极端硬保险：拒绝盘符根目录本身、Windows 目录本身。

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <cwchar>
#include <cwctype>

#pragma comment(lib, "psapi.lib")

static std::wstring ToLowerW(std::wstring s) {
    for (wchar_t& c : s) {
        c = (wchar_t)towlower(c);
    }
    return s;
}

// 进程名归一化：取 basename、去最后一个扩展名、转小写。
static std::wstring NormalizeProcName(std::wstring name) {
    size_t pos = name.find_last_of(L"\\/");
    if (pos != std::wstring::npos) {
        name = name.substr(pos + 1);
    }
    size_t dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos && dot > 0) {
        name = name.substr(0, dot);
    }
    return ToLowerW(name);
}

// skip_names: NUL 分隔、双 NUL 结束。空指针视为空名单。
static std::vector<std::wstring> ParseSkipNames(const wchar_t* skip_names) {
    std::vector<std::wstring> out;
    if (!skip_names) return out;

    const wchar_t* p = skip_names;
    while (*p) {
        const wchar_t* end = p;
        while (*end) ++end;

        std::wstring name(p, (size_t)(end - p));
        name = NormalizeProcName(name);
        if (!name.empty()) {
            out.push_back(name);
        }
        p = end + 1;
    }
    return out;
}

static std::wstring GetFullPathNameAlloc(const std::wstring& path) {
    DWORD len = GetFullPathNameW(path.c_str(), 0, NULL, NULL);
    if (len == 0) return path;

    std::vector<wchar_t> buf((size_t)len + 1);
    DWORD n = GetFullPathNameW(path.c_str(), (DWORD)buf.size(), buf.data(), NULL);
    if (n == 0) return path;

    if (n >= buf.size()) {
        buf.resize((size_t)n + 1);
        n = GetFullPathNameW(path.c_str(), (DWORD)buf.size(), buf.data(), NULL);
        if (n == 0 || n >= buf.size()) return path;
    }
    return std::wstring(buf.data(), n);
}

// 统一加 \\?\ 长路径前缀；支持盘符与 UNC。
static std::wstring NormalizeToLongPath(const std::wstring& path) {
    if (path.empty()) return path;

    // 已带长路径前缀或设备路径，不重复改写。
    if (path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0) {
        return path;
    }

    std::wstring full = GetFullPathNameAlloc(path);
    if (full.empty()) full = path;

    if (full.rfind(L"\\\\?\\", 0) == 0 || full.rfind(L"\\\\.\\", 0) == 0) {
        return full;
    }

    if (full.size() >= 2 && full[0] == L'\\' && full[1] == L'\\') {
        return L"\\\\?\\UNC\\" + full.substr(2);
    }
    return L"\\\\?\\" + full;
}

static std::wstring JoinPath(const std::wstring& dir, const std::wstring& name) {
    if (dir.empty()) return name;
    if (dir.back() == L'\\') return dir + name;
    return dir + L"\\" + name;
}

static std::wstring TrimTrailingBackslash(const std::wstring& s) {
    std::wstring r = s;
    while (r.size() > 1 && r.back() == L'\\') {
        // 不裁掉 \\?\C:\ 这种盘符根。
        if (r.size() == 7 &&
            r[0] == L'\\' && r[1] == L'\\' && r[2] == L'?' &&
            r[3] == L'\\' && r[5] == L':') {
            break;
        }
        // 不裁掉 C:\ 这种普通盘符根。
        if (r.size() == 3 && r[1] == L':') {
            break;
        }
        r.pop_back();
    }
    return r;
}

static bool EqualPathNoTrailing(const std::wstring& a, const std::wstring& b) {
    return ToLowerW(TrimTrailingBackslash(a)) ==
           ToLowerW(TrimTrailingBackslash(b));
}

static bool IsDriveRootLong(const std::wstring& p) {
    // 盘符根（长路径前缀形式）
    if (p.size() == 7 &&
        p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\' &&
        p[5] == L':' && p[6] == L'\\') {
        wchar_t c = p[4];
        if ((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z')) return true;
    }
    // 防御性：\\?\C:
    if (p.size() == 6 &&
        p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\' &&
        p[5] == L':') {
        wchar_t c = p[4];
        if ((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z')) return true;
    }
    return false;
}

static std::wstring GetWindowsDirLong() {
    WCHAR win[MAX_PATH + 1];
    UINT n = GetWindowsDirectoryW(win, MAX_PATH + 1);
    if (n == 0 || n >= MAX_PATH + 1) return L"";
    return NormalizeToLongPath(std::wstring(win, n));
}

// 极端硬保险：只拒绝盘符根目录本身、Windows 目录本身。
static bool IsForbiddenLongPath(const std::wstring& longPath) {
    if (longPath.empty()) return false;
    if (IsDriveRootLong(longPath)) return true;

    std::wstring win = GetWindowsDirLong();
    if (!win.empty() && EqualPathNoTrailing(longPath, win)) return true;
    return false;
}

static unsigned long long dir_size_impl(const std::wstring& dir, int depth,
                                         int* failed) {
    if (depth > 32) {
        if (failed) ++(*failed);
        return 0;
    }

    unsigned long long total = 0;
    WIN32_FIND_DATAW fd;
    std::wstring pattern = JoinPath(dir, L"*");
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (failed) ++(*failed);
        return 0;
    }

    for (;;) {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            std::wstring full = JoinPath(dir, fd.cFileName);

            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    total += dir_size_impl(full, depth + 1, failed);
                }
            } else {
                // 不跟随文件符号链接/重解析点。
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    total += (unsigned long long)fd.nFileSizeLow +
                             ((unsigned long long)fd.nFileSizeHigh << 32);
                }
            }
        }

        if (!FindNextFileW(h, &fd)) {
            DWORD e = GetLastError();
            if (e != ERROR_NO_MORE_FILES) {
                if (failed) ++(*failed);
            }
            break;
        }
    }
    FindClose(h);
    return total;
}

static unsigned long long dir_size_entry(const std::wstring& longPath,
                                         int* failed) {
    // 根路径本身是重解析点：不跟随，直接按 0 计。
    DWORD attrs = GetFileAttributesW(longPath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES &&
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return 0;
    }
    return dir_size_impl(longPath, 0, failed);
}

static int delete_tree_impl(const std::wstring& dir, int depth, int* failed) {
    if (depth > 32) {
        if (failed) ++(*failed);
        return 0;
    }

    int removed = 0;
    WIN32_FIND_DATAW fd;
    std::wstring pattern = JoinPath(dir, L"*");
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (failed) ++(*failed);
        return 0;
    }

    for (;;) {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            std::wstring full = JoinPath(dir, fd.cFileName);

            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    // 重解析点：只删链接本身，不进入目标。
                    if (!RemoveDirectoryW(full.c_str())) {
                        SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                        if (!RemoveDirectoryW(full.c_str())) {
                            if (failed) ++(*failed);
                        }
                    }
                } else {
                    removed += delete_tree_impl(full, depth + 1, failed);
                    if (!RemoveDirectoryW(full.c_str())) {
                        SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                        if (!RemoveDirectoryW(full.c_str())) {
                            if (failed) ++(*failed);
                        }
                    }
                }
            } else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (DeleteFileW(full.c_str())) {
                    ++removed;
                } else {
                    if (failed) ++(*failed);
                }
            }
        }

        if (!FindNextFileW(h, &fd)) {
            DWORD e = GetLastError();
            if (e != ERROR_NO_MORE_FILES) {
                if (failed) ++(*failed);
            }
            break;
        }
    }
    FindClose(h);
    return removed;
}

extern "C" {

// 枚举进程：输出每行 "pid\tname\texe\tworkingSet\tcpu100ns\n"（UTF-16）。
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
    std::vector<WCHAR> path(32768);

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
                DWORD pathLen = (DWORD)path.size();
                if (QueryFullProcessImageNameW(h, 0, path.data(), &pathLen)) {
                    exe.assign(path.data(), pathLen);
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
                    kk.LowPart = k.dwLowDateTime;
                    kk.HighPart = k.dwHighDateTime;
                    uu.LowPart = u.dwLowDateTime;
                    uu.HighPart = u.dwHighDateTime;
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

// 批量回收工作集：skip_names 为 NUL 分隔、双 NUL 结束的进程名名单。
// 名单内进程不回收；返回成功回收数。
__declspec(dllexport) int fc_trim_working_sets(const wchar_t* skip_names) {
    std::vector<std::wstring> skip = ParseSkipNames(skip_names);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    int ok = 0;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;

            std::wstring procName = NormalizeProcName(pe.szExeFile);
            bool isProtected = false;
            for (const std::wstring& s : skip) {
                if (s == procName) {
                    isProtected = true;
                    break;
                }
            }
            if (isProtected) continue;

            HANDLE h = OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, FALSE,
                pe.th32ProcessID);
            if (!h) {
                h = OpenProcess(
                    PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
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

// 递归统计目录字节数；失败计数写入 failed。返回字节总数。
__declspec(dllexport) long long fc_dir_size(const wchar_t* path, int* failed) {
    if (failed) *failed = 0;
    if (!path) {
        if (failed) ++(*failed);
        return 0;
    }

    std::wstring lp = NormalizeToLongPath(path);
    if (lp.empty() || IsForbiddenLongPath(lp)) {
        if (failed) ++(*failed);
        return 0;
    }

    int fail = 0;
    unsigned long long total = dir_size_entry(lp, &fail);
    if (failed) *failed = fail;
    return (long long)total;
}

// 递归删除整个目录；返回删除的文件条目数，failed 输出失败条目数。
__declspec(dllexport) int fc_delete_tree(const wchar_t* path, int* failed) {
    if (failed) *failed = 0;
    if (!path) {
        if (failed) *failed = 1;
        return -1;
    }

    std::wstring lp = NormalizeToLongPath(path);
    if (lp.empty() || IsForbiddenLongPath(lp)) {
        if (failed) *failed = 1;
        return -1;
    }

    // 根路径本身是重解析点：只删链接本身，不进入目标。
    DWORD rootAttrs = GetFileAttributesW(lp.c_str());
    if (rootAttrs != INVALID_FILE_ATTRIBUTES &&
        (rootAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
        (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        int fail = 0;
        if (!RemoveDirectoryW(lp.c_str())) {
            SetFileAttributesW(lp.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (!RemoveDirectoryW(lp.c_str())) ++fail;
        }
        if (failed) *failed = fail;
        return 0;
    }

    int fail = 0;
    int removed = delete_tree_impl(lp, 0, &fail);

    if (!RemoveDirectoryW(lp.c_str())) {
        SetFileAttributesW(lp.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (!RemoveDirectoryW(lp.c_str())) ++fail;
    }

    if (failed) *failed = fail;
    return removed;
}

// 快速统计一组目录的总占用；paths 为 NUL 分隔、双 NUL 结束的宽字符数组。
// 失败计数写入 failed；返回总字节数。
__declspec(dllexport) long long fc_multi_dir_size(const wchar_t* paths,
                                                  int* failed) {
    if (failed) *failed = 0;
    if (!paths) return 0;

    long long total = 0;
    int fail = 0;
    const wchar_t* p = paths;

    while (*p) {
        const wchar_t* end = p;
        while (*end) ++end;

        std::wstring one(p, (size_t)(end - p));
        if (!one.empty()) {
            std::wstring lp = NormalizeToLongPath(one);
            if (lp.empty() || IsForbiddenLongPath(lp)) {
                ++fail;
            } else {
                int f = 0;
                total += (long long)dir_size_entry(lp, &f);
                fail += f;
            }
        }

        p = end + 1;
    }

    if (failed) *failed = fail;
    return total;
}

}  // extern "C"

BOOL APIENTRY DllMain(HANDLE, DWORD, LPVOID) { return TRUE; }
