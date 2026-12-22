using System.Runtime.InteropServices;

namespace SqlSentinel.Local;

// The same local-only socket policy as the T01 restore, synchronized across CLR threads.
internal static class Offline
{
    private const string Library = "libseccomp.so.2";
    [StructLayout(LayoutKind.Sequential)]
    private struct Comparison
    {
        public uint Argument;
        public int Operator;
        public ulong Value;
        public ulong Other;
    }

    [DllImport(Library)] private static extern IntPtr seccomp_init(uint action);
    [DllImport(Library)] private static extern int seccomp_attr_set(IntPtr context, int attribute, uint value);
    [DllImport(Library)] private static extern int seccomp_syscall_resolve_name(string name);
    [DllImport(Library)] private static extern int seccomp_rule_add_array(IntPtr context, uint action, int syscall,
        uint count, [In] Comparison[] comparisons);
    [DllImport(Library)] private static extern int seccomp_load(IntPtr context);
    [DllImport(Library)] private static extern void seccomp_release(IntPtr context);

    internal static void Enforce()
    {
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException();
        var context = seccomp_init(0x7fff0000); // SCMP_ACT_ALLOW
        if (context == IntPtr.Zero) throw new InvalidOperationException();
        try
        {
            if (seccomp_attr_set(context, 4, 1) != 0) throw new InvalidOperationException(); // TSYNC
            foreach (var name in new[] { "socket", "socketpair", "io_uring_setup" })
            {
                Comparison[] filter = name == "io_uring_setup" ? [] : [new() { Operator = 1, Value = 1 }]; // != AF_UNIX
                int syscall = seccomp_syscall_resolve_name(name);
                if (syscall < 0 || seccomp_rule_add_array(context, 0x00050001, syscall, (uint)filter.Length, filter) != 0)
                    throw new InvalidOperationException();
            }
            if (seccomp_load(context) != 0) throw new InvalidOperationException();
        }
        finally { seccomp_release(context); }
    }
}
