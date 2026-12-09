// DirectKill.cs — Direct Syscall 强力结束
// 火绒/360 会在内存里的 ntdll!NtTerminateProcess 头部写一个 E9 跳转做拦截审计。
// 这里换一条路：从磁盘上的 ntdll.dll 原始文件里读出干净的系统调用号（SSN），
// 自己拼一条 mov r10,rcx / mov eax,SSN / syscall / ret 的桩，直接进内核。
// 只读磁盘文件，不修改任何东西。
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace BackendProcessor
{
    static class DirectKill
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint allocType, uint protect);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int TermDel(IntPtr handle, int status);

        public static bool Available;
        public static int Ssn = -1;
        public static string Why = "";
        public static bool HookedInMemory;   // 内存里的 NtTerminateProcess 是否被挂钩

        static TermDel _term;
        static IntPtr _code;

        static DirectKill() { try { Init(); } catch (Exception ex) { Available = false; Why = ex.Message; } }

        static void Init()
        {
            if (IntPtr.Size != 8) { Why = "仅支持 64 位"; return; }

            // 1. 看内存里那个函数有没有被改（决定值不值得走这条路）
            try
            {
                IntPtr nt = GetModuleHandleW("ntdll.dll");
                IntPtr memAddr = GetProcAddress(nt, "NtTerminateProcess");
                if (memAddr != IntPtr.Zero)
                {
                    byte[] h = new byte[4];
                    Marshal.Copy(memAddr, h, 0, 4);
                    HookedInMemory = (h[0] == 0xE9 || h[0] == 0xEB || h[0] == 0xE8);
                }
            }
            catch { }

            // 2. 从磁盘原始 ntdll 读系统调用号
            string dll = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "ntdll.dll");
            if (!File.Exists(dll)) { Why = "找不到 ntdll.dll"; return; }

            byte[] file = File.ReadAllBytes(dll);
            Ssn = ReadSsn(file, "NtTerminateProcess");
            if (Ssn < 0) { Why = "磁盘 ntdll 里没解析到系统调用号"; return; }

            // 3. 拼桩：mov r10,rcx / mov eax,SSN / syscall / ret
            byte[] stub = new byte[] {
                0x4C,0x8B,0xD1,
                0xB8,(byte)(Ssn),(byte)(Ssn >> 8),(byte)(Ssn >> 16),(byte)(Ssn >> 24),
                0x0F,0x05,
                0xC3
            };
            _code = VirtualAlloc(IntPtr.Zero, (UIntPtr)stub.Length, 0x3000, 0x40);
            if (_code == IntPtr.Zero) { Why = "分配可执行内存失败"; return; }
            Marshal.Copy(stub, 0, _code, stub.Length);
            _term = (TermDel)Marshal.GetDelegateForFunctionPointer(_code, typeof(TermDel));
            Available = true;
            Why = "就绪";
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr GetModuleHandleW(string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
        static extern IntPtr GetProcAddress(IntPtr mod, string name);

        /// <summary>结束进程。成功返回 true</summary>
        public static bool Kill(uint pid, out string msg)
        {
            msg = "";
            if (!Available) { msg = "Direct Syscall 不可用：" + Why; return false; }

            IntPtr h = OpenProcess(0x0001, false, pid);   // PROCESS_TERMINATE
            if (h == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                msg = "拿不到进程句柄（错误 " + err + "），可能受保护或权限不足";
                return false;
            }
            try
            {
                int st = _term(h, -1);
                if (st >= 0) { msg = "已通过内核直接结束（NTSTATUS 0x" + st.ToString("X8") + "）"; return true; }
                msg = "内核返回 NTSTATUS 0x" + st.ToString("X8");
                return false;
            }
            catch (Exception ex) { msg = ex.Message; return false; }
            finally { CloseHandle(h); }
        }

        // ---------- PE 解析（读磁盘文件） ----------
        static int ReadSsn(byte[] f, string func)
        {
            if (f.Length < 0x200) return -1;
            int lfanew = BitConverter.ToInt32(f, 0x3C);
            if (lfanew <= 0 || lfanew + 0x18 + 0x78 > f.Length) return -1;

            int opt = lfanew + 0x18;
            int exportRva = BitConverter.ToInt32(f, opt + 0x70);
            if (exportRva <= 0) return -1;

            int exp = Rva(f, lfanew, exportRva);
            if (exp <= 0 || exp + 0x28 > f.Length) return -1;

            int numNames = BitConverter.ToInt32(f, exp + 0x18);
            int addrNames = BitConverter.ToInt32(f, exp + 0x20);
            int addrFuncs = BitConverter.ToInt32(f, exp + 0x1C);
            int addrOrd = BitConverter.ToInt32(f, exp + 0x24);

            int namesOff = Rva(f, lfanew, addrNames);
            int funcsOff = Rva(f, lfanew, addrFuncs);
            int ordOff = Rva(f, lfanew, addrOrd);
            if (namesOff < 0 || funcsOff < 0 || ordOff < 0) return -1;

            for (int i = 0; i < numNames; i++)
            {
                int nameRva = BitConverter.ToInt32(f, namesOff + i * 4);
                int nameOff = Rva(f, lfanew, nameRva);
                if (nameOff < 0) continue;
                string nm = ReadStr(f, nameOff);
                if (!string.Equals(nm, func, StringComparison.Ordinal)) continue;

                int ord = BitConverter.ToUInt16(f, ordOff + i * 2);
                int funcRva = BitConverter.ToInt32(f, funcsOff + ord * 4);
                int funcOff = Rva(f, lfanew, funcRva);
                if (funcOff < 0 || funcOff + 8 > f.Length) return -1;

                // 4C 8B D1 B8 xx xx xx xx
                if (f[funcOff] == 0x4C && f[funcOff + 1] == 0x8B && f[funcOff + 2] == 0xD1 && f[funcOff + 3] == 0xB8)
                    return BitConverter.ToInt32(f, funcOff + 4);
                return -1;
            }
            return -1;
        }

        static int Rva(byte[] f, int lfanew, int rva)
        {
            int numSec = BitConverter.ToUInt16(f, lfanew + 6);
            int optSize = BitConverter.ToUInt16(f, lfanew + 0x14);
            int secOff = lfanew + 0x18 + optSize;
            for (int i = 0; i < numSec; i++)
            {
                int s = secOff + i * 40;
                if (s + 40 > f.Length) break;
                int virtSize = BitConverter.ToInt32(f, s + 8);
                int virtAddr = BitConverter.ToInt32(f, s + 12);
                int rawSize = BitConverter.ToInt32(f, s + 16);
                int rawPtr = BitConverter.ToInt32(f, s + 20);
                int span = Math.Max(virtSize, rawSize);
                if (rva >= virtAddr && rva < virtAddr + span)
                    return rawPtr + (rva - virtAddr);
            }
            return rva < f.Length ? rva : -1;
        }

        static string ReadStr(byte[] f, int off)
        {
            int n = 0;
            while (off + n < f.Length && f[off + n] != 0 && n < 128) n++;
            return Encoding.ASCII.GetString(f, off, n);
        }

        public static string Describe()
        {
            if (!Available) return "Direct Syscall：不可用（" + Why + "）";
            return string.Format("Direct Syscall：已就绪　NtTerminateProcess 系统调用号 = 0x{0:X}（从磁盘 ntdll 读取）{1}",
                Ssn, HookedInMemory ? "　内存中该函数已被挂钩，正好绕过" : "　内存中该函数未被挂钩");
        }
    }
}
