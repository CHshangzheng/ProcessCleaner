// HookScan.cs — 系统 API 挂钩检测
// 直接读 ntdll 导出表，逐个看函数开头的机器码：
//   E9 xx xx xx xx      = JMP rel32，典型的用户态内联 hook（EDR/杀软最喜欢）
//   FF 25 / 48 FF 25    = 跳转表 hook
//   CC                  = int3 断点
//   4C 8B D1 B8         = 正常的 syscall 桩（mov r10,rcx; mov eax,SSN）
// 全程只读，不改任何东西。
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace BackendProcessor
{
    static class HookScan
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr GetModuleHandleW(string name);

        // EDR / 杀软最常挂的 24 个函数
        static readonly string[] Targets = {
            "NtCreateFile","NtOpenFile","NtReadFile","NtWriteFile","NtDeleteFile",
            "NtOpenProcess","NtTerminateProcess","NtSuspendProcess","NtResumeProcess",
            "NtQuerySystemInformation","NtQueryInformationProcess","NtSetInformationProcess",
            "NtProtectVirtualMemory","NtAllocateVirtualMemory","NtWriteVirtualMemory","NtReadVirtualMemory",
            "NtCreateThreadEx","NtQueueApcThread","NtSetContextThread","NtResumeThread",
            "NtCreateKey","NtSetValueKey","NtDeleteKey","NtLoadDriver",
            "NtDeviceIoControlFile","NtCreateUserProcess","NtMapViewOfSection","NtUnmapViewOfSection"
        };

        public class Hit
        {
            public string Name;
            public string Bytes;
            public string Verdict;
            public bool Suspicious;
        }

        public static List<Hit> Scan(StringBuilder log)
        {
            List<Hit> result = new List<Hit>();
            IntPtr baseAddr = GetModuleHandleW("ntdll.dll");
            if (baseAddr == IntPtr.Zero)
            {
                if (log != null) log.AppendLine("拿不到 ntdll 基址");
                return result;
            }

            try
            {
                int lfanew = Marshal.ReadInt32(baseAddr, 0x3C);
                IntPtr nt = new IntPtr(baseAddr.ToInt64() + lfanew);
                uint exportRva = (uint)Marshal.ReadInt32(nt, 0x88);   // DataDirectory[0].VirtualAddress

                IntPtr exp = new IntPtr(baseAddr.ToInt64() + exportRva);
                uint numNames = (uint)Marshal.ReadInt32(exp, 0x18);
                uint addrNames = (uint)Marshal.ReadInt32(exp, 0x20);
                uint addrFuncs = (uint)Marshal.ReadInt32(exp, 0x1C);
                uint addrOrd = (uint)Marshal.ReadInt32(exp, 0x24);

                Dictionary<string, IntPtr> map = new Dictionary<string, IntPtr>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> want = new HashSet<string>(Targets, StringComparer.OrdinalIgnoreCase);

                for (uint i = 0; i < numNames; i++)
                {
                    uint nameRva = (uint)Marshal.ReadInt32(new IntPtr(baseAddr.ToInt64() + addrNames + i * 4));
                    string nm = ReadAscii(new IntPtr(baseAddr.ToInt64() + nameRva), 128);
                    if (nm == null || !want.Contains(nm)) continue;

                    ushort ord = (ushort)Marshal.ReadInt16(new IntPtr(baseAddr.ToInt64() + addrOrd + i * 2));
                    uint funcRva = (uint)Marshal.ReadInt32(new IntPtr(baseAddr.ToInt64() + addrFuncs + ord * 4));
                    if (funcRva == 0) continue;
                    map[nm] = new IntPtr(baseAddr.ToInt64() + funcRva);
                }

                foreach (string name in Targets)
                {
                    IntPtr addr;
                    if (!map.TryGetValue(name, out addr)) continue;

                    byte[] b = new byte[16];
                    try { Marshal.Copy(addr, b, 0, 16); } catch { continue; }

                    Hit h = new Hit();
                    h.Name = name;
                    h.Bytes = Hex(b, 8);

                    if (b[0] == 0xE9) { h.Verdict = "内联 JMP 跳走（已被挂钩）"; h.Suspicious = true; }
                    else if (b[0] == 0xEB) { h.Verdict = "短跳转（已被挂钩）"; h.Suspicious = true; }
                    else if (b[0] == 0xE8) { h.Verdict = "被改成 call（可疑）"; h.Suspicious = true; }
                    else if (b[0] == 0xCC) { h.Verdict = "int3 断点（被调试器/保护占用）"; h.Suspicious = true; }
                    else if (b[0] == 0xFF && b[1] == 0x25) { h.Verdict = "跳转表 hook"; h.Suspicious = true; }
                    else if (b[0] == 0x48 && b[1] == 0xFF && b[2] == 0x25) { h.Verdict = "RIP 相对跳转 hook"; h.Suspicious = true; }
                    else if (b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1 && b[3] == 0xB8) { h.Verdict = "原生 syscall 桩（干净）"; }
                    else if (b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xEC) { h.Verdict = "常规函数入口（干净）"; }
                    else { h.Verdict = "其他入口形态"; }

                    result.Add(h);
                }
            }
            catch (Exception ex)
            {
                if (log != null) log.AppendLine("扫描出错：" + ex.Message);
            }
            return result;
        }

        static string ReadAscii(IntPtr p, int max)
        {
            try
            {
                byte[] tmp = new byte[max];
                Marshal.Copy(p, tmp, 0, max);
                int n = 0;
                while (n < max && tmp[n] != 0) n++;
                return Encoding.ASCII.GetString(tmp, 0, n);
            }
            catch { return null; }
        }

        static string Hex(byte[] b, int n)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n && i < b.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(b[i].ToString("X2"));
            }
            return sb.ToString();
        }

        /// <summary>返回被挂钩数量（用于巡检打分）</summary>
        public static int CountHooked(List<Hit> hits)
        {
            int n = 0;
            for (int i = 0; i < hits.Count; i++) if (hits[i].Suspicious) n++;
            return n;
        }
    }
}
