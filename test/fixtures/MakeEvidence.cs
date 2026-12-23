// Test only: makes small evidence files with known content, so the readers can be checked
// without using anybody's real data.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class MakeEvidence {
    static void P(byte[] b, int o, byte[] v) { Buffer.BlockCopy(v, 0, b, o, v.Length); }
    static void U16(byte[] b, int o, int v) { P(b, o, BitConverter.GetBytes((ushort)v)); }
    static void U32(byte[] b, int o, long v) { P(b, o, BitConverter.GetBytes((uint)v)); }
    static void I64(byte[] b, int o, long v) { P(b, o, BitConverter.GetBytes(v)); }

    public static byte[] Shim(string[] paths, DateTime modified) {
        var m = new MemoryStream(); byte[] h = new byte[52]; U32(h, 0, 52); m.Write(h, 0, 52);
        foreach (string p in paths) {
            byte[] n = Encoding.Unicode.GetBytes(p), e = new byte[12 + 2 + n.Length + 8 + 4 + 4];
            U32(e, 0, 0x73743031); U32(e, 8, e.Length - 12); U16(e, 12, n.Length); P(e, 14, n); I64(e, 14 + n.Length, modified.ToFileTimeUtc()); U32(e, 22 + n.Length, 4);
            m.Write(e, 0, e.Length);
        }
        return m.ToArray();
    }

    // A jump list file: header, one FAT sector, one folder sector, then the list itself (over 4096 bytes: no mini stream).
    public static byte[] Jump(string path, DateTime opened, int count, string computer) {
        byte[] n = Encoding.Unicode.GetBytes(path), list = new byte[4608]; U32(list, 0, 4); U32(list, 4, 1);
        P(list, 32 + 72, Encoding.ASCII.GetBytes(computer)); I64(list, 32 + 100, opened.ToFileTimeUtc()); U32(list, 32 + 108, 0xFFFFFFFF); U32(list, 32 + 116, count); U16(list, 32 + 128, path.Length); P(list, 32 + 130, n);
        byte[] f = new byte[512 * (3 + 9)]; P(f, 0, new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 });
        U16(f, 26, 3); U16(f, 28, 0xFFFE); U16(f, 30, 9); U16(f, 32, 6); U32(f, 44, 1); U32(f, 48, 1); U32(f, 56, 4096); U32(f, 60, 0xFFFFFFFE); U32(f, 68, 0xFFFFFFFE);
        for (int i = 0; i < 109; i++) U32(f, 76 + 4 * i, i == 0 ? 0L : 0xFFFFFFFFL);
        for (int i = 0; i < 128; i++) U32(f, 512 + 4 * i, i == 0 ? 0xFFFFFFFDL : i == 1 || i == 10 ? 0xFFFFFFFEL : i < 10 ? i + 1L : 0xFFFFFFFFL);
        Entry(f, 1024, "Root Entry", 5, 0xFFFFFFFE, 0); Entry(f, 1152, "DestList", 2, 2, list.Length); P(f, 1536, list); return f;
    }
    static void Entry(byte[] f, int o, string name, byte type, long start, int size) { byte[] n = Encoding.Unicode.GetBytes(name); P(f, o, n); U16(f, o + 64, n.Length + 2); f[o + 66] = type; U32(f, o + 116, start); U32(f, o + 120, size); }

    // One $MFT record with its two protected sector ends.
    public static byte[] MftRecord(int no, string name, int parent, bool folder, bool deleted, DateTime made, DateTime nameMade, string url) {
        byte[] r = new byte[1024]; U32(r, 0, 0x454C4946); U16(r, 4, 48); U16(r, 6, 3); U16(r, 20, 56); U16(r, 22, (deleted ? 0 : 1) | (folder ? 2 : 0)); U32(r, 28, 1024); int o = 56;
        U32(r, o, 0x10); U32(r, o + 4, 72); U32(r, o + 16, 48); U16(r, o + 20, 24); for (int i = 0; i < 4; i++) I64(r, o + 24 + 8 * i, made.ToFileTimeUtc()); o += 72;
        byte[] n = Encoding.Unicode.GetBytes(name); int len = (24 + 66 + n.Length + 7) & ~7;
        U32(r, o, 0x30); U32(r, o + 4, len); U32(r, o + 16, 66 + n.Length); U16(r, o + 20, 24); I64(r, o + 24, (uint)parent | (1L << 48)); for (int i = 0; i < 4; i++) I64(r, o + 32 + 8 * i, nameMade.ToFileTimeUtc()); r[o + 24 + 64] = (byte)name.Length; r[o + 24 + 65] = 1; P(r, o + 90, n); o += len;
        if (url != null) { byte[] z = Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=" + url + "\r\n"), sn = Encoding.Unicode.GetBytes("Zone.Identifier"); len = (24 + 32 + z.Length + 7) & ~7;
            U32(r, o, 0x80); U32(r, o + 4, len); r[o + 9] = 15; U16(r, o + 10, 24); U32(r, o + 16, z.Length); U16(r, o + 20, 56); P(r, o + 24, sn); P(r, o + 56, z); o += len; }
        U32(r, o, 0xFFFFFFFF); U16(r, 48, 0xABCD); for (int i = 1; i < 3; i++) { U16(r, 48 + 2 * i, BitConverter.ToUInt16(r, i * 512 - 2)); U16(r, i * 512 - 2, 0xABCD); }
        return r;
    }
    public static byte[] Usn(int file, int parent, string name, long reason, DateTime t) {
        byte[] n = Encoding.Unicode.GetBytes(name), r = new byte[(60 + n.Length + 7) & ~7]; U32(r, 0, r.Length); U16(r, 4, 2); I64(r, 8, file); I64(r, 16, parent); I64(r, 32, t.ToFileTimeUtc()); U32(r, 40, reason); U16(r, 56, n.Length); U16(r, 58, 60); P(r, 60, n); return r;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegLoadAppKeyW(string file, out Microsoft.Win32.SafeHandles.SafeRegistryHandle key, uint access, uint options, uint reserved);
    // A new registry file; no administrator rights needed. Caller closes the key.
    public static Microsoft.Win32.RegistryKey NewHive(string file) {
        Microsoft.Win32.SafeHandles.SafeRegistryHandle h; int e = RegLoadAppKeyW(file, out h, 0xF003F, 1, 0);
        if (e != 0) throw new InvalidOperationException("test registry file error " + e);
        return Microsoft.Win32.RegistryKey.FromHandle(h);
    }

    const string D = "esent.dll";
    [StructLayout(LayoutKind.Sequential)] struct Def { public uint cb, id, type; public ushort country, lang, cp, collate; public uint max, grbit; }
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetSetSystemParameterW(ref IntPtr i, IntPtr s, uint id, IntPtr v, string t);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetCreateInstanceW(out IntPtr i, string name);
    [DllImport(D)] static extern int JetInit(ref IntPtr i);
    [DllImport(D)] static extern int JetTerm(IntPtr i);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetBeginSessionW(IntPtr i, out IntPtr s, string u, string p);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetCreateDatabaseW(IntPtr s, string f, string c, out uint db, uint g);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetCreateTableW(IntPtr s, uint db, string n, uint pages, uint density, out IntPtr t);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetAddColumnW(IntPtr s, IntPtr t, string n, ref Def d, IntPtr v, uint cb, out uint id);
    [DllImport(D)] static extern int JetPrepareUpdate(IntPtr s, IntPtr t, uint p);
    [DllImport(D)] static extern int JetSetColumn(IntPtr s, IntPtr t, uint c, byte[] b, uint cb, uint g, IntPtr x);
    [DllImport(D)] static extern int JetUpdate(IntPtr s, IntPtr t, byte[] b, uint cb, out uint got);
    [DllImport(D)] static extern int JetBeginTransaction(IntPtr s);
    [DllImport(D)] static extern int JetCommitTransaction(IntPtr s, uint g);
    static void Ok(int e) { if (e < 0) throw new InvalidOperationException("test database error " + e); }
    static IntPtr Table(IntPtr s, uint db, string name, string[] cols, uint[] types, uint[] ids) {
        IntPtr t; Ok(JetCreateTableW(s, db, name, 1, 100, out t));
        for (int i = 0; i < cols.Length; i++) { var d = new Def(); d.cb = 28; d.type = types[i]; Ok(JetAddColumnW(s, t, cols[i], ref d, IntPtr.Zero, 0, out ids[i])); }
        return t;
    }
    static void Row(IntPtr s, IntPtr t, uint[] ids, params byte[][] v) { Ok(JetBeginTransaction(s)); Ok(JetPrepareUpdate(s, t, 0)); for (int i = 0; i < v.Length; i++) Ok(JetSetColumn(s, t, ids[i], v[i], (uint)v[i].Length, 0, IntPtr.Zero)); uint g; Ok(JetUpdate(s, t, null, 0, out g)); Ok(JetCommitTransaction(s, 0)); }
    public static void Srum(string file, string dir, string program, string sid, DateTime[] hours, long sentEach) {
        IntPtr i, s; Ok(JetCreateInstanceW(out i, "make" + Guid.NewGuid().ToString("N"))); dir = dir.TrimEnd('\\') + "\\";
        for (uint k = 0; k < 3; k++) JetSetSystemParameterW(ref i, IntPtr.Zero, k, IntPtr.Zero, dir); JetSetSystemParameterW(ref i, IntPtr.Zero, 34, IntPtr.Zero, "Off"); JetSetSystemParameterW(ref i, IntPtr.Zero, 50, (IntPtr)1, null);
        Ok(JetInit(ref i));
        try {
            Ok(JetBeginSessionW(i, out s, null, null)); uint db; Ok(JetCreateDatabaseW(s, file, null, out db, 0));
            var a = new uint[3]; IntPtr m = Table(s, db, "SruDbIdMapTable", new[] { "IdType", "IdIndex", "IdBlob" }, new uint[] { 2, 4, 11 }, a);
            Row(s, m, a, new byte[] { 0 }, BitConverter.GetBytes(7), Encoding.Unicode.GetBytes(program + "\0"));
            var u = new System.Security.Principal.SecurityIdentifier(sid); byte[] ub = new byte[u.BinaryLength]; u.GetBinaryForm(ub, 0); Row(s, m, a, new byte[] { 3 }, BitConverter.GetBytes(9), ub);
            var c = new uint[5]; IntPtr t = Table(s, db, "{973F5D5C-1D90-4944-BE8E-24B94231A174}", new[] { "TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd" }, new uint[] { 8, 4, 4, 15, 15 }, c);
            foreach (DateTime h in hours) Row(s, t, c, BitConverter.GetBytes(h.ToUniversalTime().ToOADate()), BitConverter.GetBytes(7), BitConverter.GetBytes(9), BitConverter.GetBytes(sentEach), BitConverter.GetBytes(1000L));
        } finally { JetTerm(i); }
    }
}
