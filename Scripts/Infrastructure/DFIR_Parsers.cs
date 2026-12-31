// Readers for Windows evidence files that Windows itself offers no simple way to read.
// They only read. Every file may be damaged or hostile: all positions are checked, loops
// have limits, and one bad record never stops the rest. C# 5: PowerShell 5.1 compiles this.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace HawkParse {

static class B {
    public static ushort U16(byte[] b, int o) { return BitConverter.ToUInt16(b, o); }
    public static uint U32(byte[] b, int o) { return BitConverter.ToUInt32(b, o); }
    public static long I64(byte[] b, int o) { return BitConverter.ToInt64(b, o); }
    public static string Time(long ft) {
        if (ft <= 0 || ft > 2650467743990000000L) return null;
        return DateTime.FromFileTimeUtc(ft).ToString("o");
    }
    public static string Uni(byte[] b, int o, int bytes) { return Encoding.Unicode.GetString(b, o, bytes).TrimEnd('\0'); }
}

// ---- Registry file (regf), read without loading it into Windows -----------------------
public class Hive {
    readonly byte[] b;
    public int LogEntriesApplied;
    public Hive(string path) {
        b = File.ReadAllBytes(path);
        if (b.Length < 8192 || B.U32(b, 0) != 0x66676572) throw new InvalidDataException("not a registry file");
        // Recent changes can sit only in the two log files beside it.
        var logs = new List<byte[]>();
        foreach (string e in new[] { ".LOG1", ".LOG2" })
            if (File.Exists(path + e)) { byte[] l = File.ReadAllBytes(path + e); if (l.Length > 512 && B.U32(l, 0) == 0x66676572) logs.Add(l); }
        logs.Sort(delegate(byte[] x, byte[] y) { return B.U32(x, 4).CompareTo(B.U32(y, 4)); });
        uint next = B.U32(b, 8);
        if (B.U32(b, 4) == next) return;                       // nothing was pending
        foreach (byte[] l in logs) {
            int o = 512;
            while (o + 40 <= l.Length && B.U32(l, o) == 0x454C7648) {     // HvLE
                uint size = B.U32(l, o + 4), seq = B.U32(l, o + 12), bins = B.U32(l, o + 16), n = B.U32(l, o + 20);
                if (size < 512 || o + (long)size > l.Length || n > 65536) break;
                if (seq == next && 4096L + bins <= int.MaxValue) {
                    if (4096 + bins > b.Length) Array.Resize(ref b, (int)(4096 + bins));
                    long data = o + 40 + 8L * n;
                    for (int i = 0; i < n; i++) {
                        uint at = B.U32(l, o + 40 + 8 * i), len = B.U32(l, o + 44 + 8 * i);
                        if (data + len > o + (long)size || 4096L + at + len > b.Length) break;
                        Buffer.BlockCopy(l, (int)data, b, (int)(4096 + at), (int)len);
                        data += len;
                    }
                    next++; LogEntriesApplied++;
                }
                o += (int)size;
            }
        }
    }
    int Cell(uint off) { long p = 4096L + off + 4; if (off == 0xFFFFFFFF || p + 8 > b.Length) return -1; return (int)p; }
    public int Root { get { return Cell(B.U32(b, 36)); } }
    bool IsKey(int k) { return k > 0 && k + 76 <= b.Length && b[k] == 'n' && b[k + 1] == 'k'; }
    string Text(int o, int len, bool ascii) { return o + len > b.Length ? "" : ascii ? Encoding.GetEncoding(1252).GetString(b, o, len) : B.Uni(b, o, len); }
    public string Name(int k) { return Text(k + 76, B.U16(b, k + 72), (B.U16(b, k + 2) & 0x20) != 0); }
    public string LastWrite(int k) { return B.Time(B.I64(b, k + 4)); }
    void Collect(int l, List<int> to, int depth) {
        if (l < 0 || depth > 4 || l + 4 > b.Length) return;
        string sig = Encoding.ASCII.GetString(b, l, 2); int n = B.U16(b, l + 2), step = sig == "lf" || sig == "lh" ? 8 : 4;
        if (sig != "lf" && sig != "lh" && sig != "li" && sig != "ri") return;
        for (int i = 0; i < n && l + 4 + (i + 1) * step <= b.Length && to.Count < 200000; i++) {
            int c = Cell(B.U32(b, l + 4 + i * step));
            if (sig == "ri") Collect(c, to, depth + 1); else if (IsKey(c)) to.Add(c);
        }
    }
    public List<int> SubKeys(int k) { var r = new List<int>(); if (IsKey(k) && B.U32(b, k + 20) > 0) Collect(Cell(B.U32(b, k + 28)), r, 0); return r; }
    public int Find(string path) {
        int k = Root;
        foreach (string part in path.Split('\\')) {
            int hit = -1;
            foreach (int s in SubKeys(k)) if (string.Equals(Name(s), part, StringComparison.OrdinalIgnoreCase)) { hit = s; break; }
            if (hit < 0) return -1;
            k = hit;
        }
        return k;
    }
    byte[] Data(int v) {
        uint raw = B.U32(b, v + 4); int len = (int)(raw & 0x7FFFFFFF);
        if ((raw & 0x80000000) != 0) { byte[] s = new byte[Math.Min(len, 4)]; Buffer.BlockCopy(b, v + 8, s, 0, s.Length); return s; }
        int d = Cell(B.U32(b, v + 8)); if (d < 0 || len > 64 * 1024 * 1024) return new byte[0];
        byte[] r = new byte[len];
        if (len > 16344 && b[d] == 'd' && b[d + 1] == 'b') {
            int list = Cell(B.U32(b, d + 4)), done = 0, n = B.U16(b, d + 2);
            for (int i = 0; i < n && done < len && list > 0; i++) {
                int seg = Cell(B.U32(b, list + 4 * i)), part = Math.Min(16344, len - done);
                if (seg < 0 || seg + part > b.Length) break;
                Buffer.BlockCopy(b, seg, r, done, part); done += part;
            }
        } else { if (d + (long)len > b.Length) return new byte[0]; Buffer.BlockCopy(b, d, r, 0, len); }
        return r;
    }
    // Every key with the time of its last change. A key has one time, whatever value in it changed.
    public int WriteTimes(string hive, StreamWriter w) {
        int n = 0; var todo = new Stack<KeyValuePair<int, string>>(); todo.Push(new KeyValuePair<int, string>(Root, hive));
        while (todo.Count > 0 && n < 5000000) {
            var k = todo.Pop(); if (!IsKey(k.Key) || k.Value.Length > 4000) continue;
            w.Write(LastWrite(k.Key) + "\t" + k.Value.Replace('\n', ' ').Replace('\r', ' ').Replace('\t', ' ').Replace('\0', ' ') + "\n"); n++;
            foreach (int s in SubKeys(k.Key)) todo.Push(new KeyValuePair<int, string>(s, k.Value + "\\" + Name(s)));
        }
        return n;
    }
    public Dictionary<string, object> Values(int k) {
        var r = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        if (!IsKey(k)) return r;
        uint n = B.U32(b, k + 36); int list = n == 0 || n == 0xFFFFFFFF ? -1 : Cell(B.U32(b, k + 40));
        for (int i = 0; i < n && i < 20000 && list > 0 && list + 4 * (i + 1) <= b.Length; i++) {
            try {
                int v = Cell(B.U32(b, list + 4 * i)); if (v < 0 || b[v] != 'v' || b[v + 1] != 'k') continue;
                string name = Text(v + 20, B.U16(b, v + 2), (B.U16(b, v + 16) & 1) != 0);
                byte[] d = Data(v); uint type = B.U32(b, v + 12);
                r[name] = type == 1 || type == 2 ? (object)B.Uni(d, 0, d.Length & ~1) : type == 4 && d.Length == 4 ? (object)B.U32(d, 0) :
                          type == 11 && d.Length == 8 ? (object)B.I64(d, 0) : d;
            } catch (ArgumentException) { } catch (IndexOutOfRangeException) { }
        }
        return r;
    }
}

// ---- ShimCache: programs Windows checked for compatibility ------------------------------
public class ShimEntry { public int Order; public string Path; public string FileModified; }
public static class ShimCache {
    // Windows 10, 11 and Server 2016 or later ("10ts" entries), newest first.
    public static List<ShimEntry> Parse(byte[] b) {
        var r = new List<ShimEntry>();
        if (b == null || b.Length < 64) return r;
        int o = (int)Math.Min(B.U32(b, 0), 4096);
        while (o + 14 <= b.Length && r.Count < 10000) {
            if (B.U32(b, o) != 0x73743031) break;
            int size = (int)B.U32(b, o + 8), plen = B.U16(b, o + 12);
            if (size < 14 || o + 12L + size > b.Length || o + 14L + plen + 8 > b.Length) break;
            r.Add(new ShimEntry { Order = r.Count + 1, Path = B.Uni(b, o + 14, plen), FileModified = B.Time(B.I64(b, o + 14 + plen)) });
            o += 12 + size;
        }
        return r;
    }
}

// ---- Jump lists: files opened from a program's taskbar or Start entry -----------------------
public class JumpEntry { public string Path; public string LastOpened; public int Count; public string FromComputer; public bool Pinned; }
public static class JumpList {
    static byte[] Chain(byte[] f, uint start, int shift, List<uint> fat, long limit) {
        var m = new MemoryStream(); int size = 1 << shift; uint s = start; int guard = 0;
        while (s < 0xFFFFFFFA && guard++ < 300000 && m.Length < limit) {
            long at = ((long)s + 1) << shift; if (at + size > f.Length) break;
            m.Write(f, (int)at, size);
            if (s >= fat.Count) break;
            s = fat[(int)s];
        }
        return m.ToArray();
    }
    public static byte[] Stream(byte[] f, string wanted) {
        if (f.Length < 1536 || B.U32(f, 0) != 0xE011CFD0) return null;
        int shift = B.U16(f, 30); if (shift != 9 && shift != 12) return null;
        int size = 1 << shift; var fat = new List<uint>(); var sectors = new List<uint>();
        for (int i = 0; i < 109; i++) { uint s = B.U32(f, 76 + 4 * i); if (s < 0xFFFFFFFA) sectors.Add(s); }
        uint d = B.U32(f, 68);
        for (int g = 0; d < 0xFFFFFFFA && g < 1000; g++) {
            long at = ((long)d + 1) << shift; if (at + size > f.Length) break;
            for (int i = 0; i < size / 4 - 1; i++) { uint s = B.U32(f, (int)at + 4 * i); if (s < 0xFFFFFFFA) sectors.Add(s); }
            d = B.U32(f, (int)at + size - 4);
        }
        foreach (uint s in sectors) { long at = ((long)s + 1) << shift; if (at + size > f.Length) break; for (int i = 0; i < size / 4; i++) fat.Add(B.U32(f, (int)at + 4 * i)); }
        byte[] dir = Chain(f, B.U32(f, 48), shift, fat, 64 << 20); uint miniStart = 0xFFFFFFFE; long miniLen = 0;
        for (int o = 0; o + 128 <= dir.Length; o += 128) {
            int nl = B.U16(dir, o + 64); if (nl < 2 || nl > 64) continue;
            string name = Encoding.Unicode.GetString(dir, o, nl - 2); long len = B.U32(dir, o + 120); uint start = B.U32(dir, o + 116);
            if (dir[o + 66] == 5) { miniStart = start; miniLen = len; continue; }
            if (dir[o + 66] != 2 || !string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase)) continue;
            byte[] data;
            if (len >= B.U32(f, 56)) data = Chain(f, start, shift, fat, len);
            else {
                byte[] mini = Chain(f, miniStart, shift, fat, miniLen), mf = Chain(f, B.U32(f, 60), shift, fat, 64 << 20);
                var m = new MemoryStream(); uint s = start; int g = 0;
                while (s < 0xFFFFFFFA && g++ < 100000 && m.Length < len && (s + 1L) * 64 <= mini.Length) {
                    m.Write(mini, (int)s * 64, 64); if ((s + 1L) * 4 > mf.Length) break; s = B.U32(mf, (int)s * 4);
                }
                data = m.ToArray();
            }
            if (data.Length > len) Array.Resize(ref data, (int)len);
            return data;
        }
        return null;
    }
    public static List<JumpEntry> Parse(string path) {
        var r = new List<JumpEntry>(); byte[] b = Stream(File.ReadAllBytes(path), "DestList");
        if (b == null || b.Length < 32) return r;
        bool v1 = B.U32(b, 0) < 2; int o = 32;
        while (o + 134 <= b.Length && r.Count < 5000) {
            int at = v1 ? 112 : 128, n = B.U16(b, o + at) * 2;
            if (n == 0 || o + at + 2 + n > b.Length) break;
            int z = 0; while (z < 16 && b[o + 72 + z] != 0) z++;
            r.Add(new JumpEntry { Path = B.Uni(b, o + at + 2, n), LastOpened = B.Time(B.I64(b, o + 100)), Pinned = BitConverter.ToInt32(b, o + 108) >= 0,
                                  Count = v1 ? 0 : (int)Math.Min(B.U32(b, o + 116), 1000000), FromComputer = Encoding.ASCII.GetString(b, o + 72, z) });
            o += at + 2 + n + (v1 ? 0 : 4);
        }
        return r;
    }
}

// ---- $MFT and the change journal ----------------------------------------------------------
public class FileRow { public string Path; public string Created; public string Modified; public string NameCreated; public bool Deleted; public long Size; public string FromUrl; internal uint Parent; internal string Name; }
public class JournalRow { public string Time; public string Path; public string What; }
public class RenameBurst { public string Extension; public int Files; public int Folders; public int KindsOfFile; public string First; public string Last; public string Example; public string NoteName; public int NoteFolders; }

public class Ntfs {
    readonly Dictionary<uint, KeyValuePair<string, uint>> dirs = new Dictionary<uint, KeyValuePair<string, uint>>();
    public List<FileRow> Files = new List<FileRow>();
    public List<JournalRow> Journal = new List<JournalRow>();
    public List<RenameBurst> Bursts = new List<RenameBurst>();
    public int Records, JournalRecords, FilesFound; public string JournalFirst, JournalLast;
    static readonly HashSet<string> Exec = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk", ".iso", ".img", ".jar", ".docm", ".xlsm" };
    static readonly string[] Drop = { "\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\", "\\perflogs\\", "\\desktop\\", "\\$recycle.bin\\", "\\windows\\tasks\\" };
    // Names that attack tools and stolen password stores are known by.
    static readonly System.Text.RegularExpressions.Regex Known = new System.Text.RegularExpressions.Regex(
        @"^(lsass.*\.(dmp|zip|7z|rar)|ntds\.dit|.*\.kirbi|mimikatz.*|procdump(64)?a?\.exe|rclone(\.exe|\.conf)|psexesvc.*|psexec(64)?\.exe|paexec.*\.exe)$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    static string Ext(string n) { int i = n.LastIndexOf('.'); return i < 0 ? "" : n.Substring(i); }
    string Full(uint parent, string name) {
        var parts = new List<string>(); parts.Add(name); int guard = 0; KeyValuePair<string, uint> d;
        while (parent != 5 && guard++ < 128) { if (!dirs.TryGetValue(parent, out d)) { parts.Add("[deleted folder]"); break; } parts.Add(d.Key); if (d.Value == parent) break; parent = d.Value; }
        parts.Reverse(); return "\\" + string.Join("\\", parts.ToArray());
    }
    // The first folder below a user-writable place: C:\\Users\\x\\AppData\\Local\\Temp\\[this]
    static string Group(string p) {
        string l = p.ToLowerInvariant(); int at = -1, len = 0;
        foreach (string d in Drop) { int i = l.LastIndexOf(d, StringComparison.Ordinal); if (i > at) { at = i; len = d.Length; } }
        int cut = at < 0 ? p.LastIndexOf('\\') : p.IndexOf('\\', at + len); 
        if (at >= 0 && l.IndexOf("\\appdata\\", StringComparison.Ordinal) == at && cut > 0) { int deeper = p.IndexOf('\\', cut + 1); if (deeper > 0) cut = deeper; }
        return cut < 0 ? "" : p.Substring(0, cut);
    }
    static bool Package(string p) { string l = p.ToLowerInvariant(); return l.Contains("\\node_modules\\") || l.Contains("\\site-packages\\") || (l.EndsWith(".js") && l.Contains("\\extensions\\")); }
    static bool InDrop(string p) { p = p.ToLowerInvariant(); foreach (string d in Drop) if (p.Contains(d)) return true; return false; }

    public void ReadMft(string path, DateTime sinceUtc, int limit) {
        long since = sinceUtc.ToFileTimeUtc();
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan)) {
            byte[] head = new byte[64]; if (fs.Read(head, 0, 64) < 64) return;
            int rs = (int)B.U32(head, 28); if (rs != 1024 && rs != 4096) rs = 1024;
            fs.Position = 0; byte[] r = new byte[rs]; uint no = 0;
            for (; ; no++) {
                int got = 0; while (got < rs) { int n = fs.Read(r, got, rs - got); if (n <= 0) break; got += n; }
                if (got < rs) break;
                if (B.U32(r, 0) != 0x454C4946) continue;
                try { One(r, rs, no, since); Records++; } catch (ArgumentException) { } catch (IndexOutOfRangeException) { }
            }
        }
        var keep = new List<FileRow>();
        foreach (FileRow f in Files) { f.Path = Full(f.Parent, f.Name); if (Known.IsMatch(f.Name) || ((f.Deleted || InDrop(f.Path)) && !Package(f.Path))) keep.Add(f); }
        keep.Sort(delegate(FileRow a, FileRow b) { return string.CompareOrdinal(b.NameCreated ?? "", a.NameCreated ?? ""); });
        // One installer or package folder can hold thousands of scripts and hide everything else.
        var per = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase); int all = keep.Count;
        keep.RemoveAll(delegate(FileRow f) {
            if (Known.IsMatch(f.Name)) return false;
            string g = Group(f.Path); int n; per.TryGetValue(g, out n); per[g] = n + 1; return n >= 25;
        });
        FilesFound = all;
        if (keep.Count > limit) keep.RemoveRange(limit, keep.Count - limit);
        Files = keep;
    }
    void One(byte[] r, int rs, uint no, long since) {
        int uo = B.U16(r, 4), un = B.U16(r, 6);                       // put the saved sector ends back
        for (int i = 1; i < un && i * 512 <= rs; i++) { r[i * 512 - 2] = r[uo + 2 * i]; r[i * 512 - 1] = r[uo + 2 * i + 1]; }
        if (B.I64(r, 32) != 0) { Continued(r, rs); return; }          // continuation of another record
        int flags = B.U16(r, 22); string name = null, url = null; uint parent = 0; byte space = 2;
        long sc = 0, sm = 0, nc = 0, size = 0;
        for (int o = B.U16(r, 20); o + 24 <= rs;) {
            uint type = B.U32(r, o); int len = (int)B.U32(r, o + 4); if (type == 0xFFFFFFFF || len < 24 || o + len > rs) break;
            bool resident = r[o + 8] == 0; int c = resident ? o + B.U16(r, o + 20) : 0, nameLen = r[o + 9];
            if (type == 0x10 && resident) { sc = B.I64(r, c); sm = B.I64(r, c + 8); }
            else if (type == 0x30 && resident) {
                byte ns = r[c + 65];
                if (name == null || (space == 2 && ns != 2)) { space = ns; name = Encoding.Unicode.GetString(r, c + 66, r[c + 64] * 2); parent = B.U32(r, c); nc = B.I64(r, c + 8); }
            } else if (type == 0x80) {
                if (nameLen == 0) size = resident ? B.U32(r, o + 16) : B.I64(r, o + 48);
                else if (resident && nameLen == 15 && Encoding.Unicode.GetString(r, o + B.U16(r, o + 10), 30) == "Zone.Identifier") {
                    string z = Encoding.Default.GetString(r, c, (int)Math.Min(B.U32(r, o + 16), rs - c));
                    foreach (string line in z.Split('\n')) if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) url = line.Substring(8).Trim();
                }
            }
            o += len;
        }
        if (name == null) return;
        if ((flags & 2) != 0) { dirs[no] = new KeyValuePair<string, uint>(name, parent); return; }
        if (Math.Max(sc, nc) < since || Files.Count > 1000000 || !(Exec.Contains(Ext(name)) || Known.IsMatch(name))) return;
        Files.Add(new FileRow { Name = name, Parent = parent, Created = B.Time(sc), Modified = B.Time(sm), NameCreated = B.Time(nc), Deleted = (flags & 1) == 0, Size = size, FromUrl = url });
    }

    // ---- everything with a time, for the timeline ------------------------------------------
    // Files in the "body" format of The Sleuth Kit, which mactime, Plaso and Hawk read:
    //   0|name|number|kind|0|0|size|read|written|record changed|created   (seconds since 1970, UTC)
    // Two dates of creation are kept by NTFS. Programs can set the first one freely; when the second
    // one differs, it gets a line of its own with ($FILE_NAME) behind the name.
    static long Unix(long ft) { return ft <= 116444736000000000L || ft > 200000000000000000L ? 0 : ft / 10000000L - 11644473600L; }
    public static StreamWriter Packed(string path) { return new StreamWriter(new System.IO.Compression.GZipStream(new FileStream(path, FileMode.Create), System.IO.Compression.CompressionMode.Compress), new UTF8Encoding(false), 1 << 16); }
    static string Line(string s) { return s.Replace('\n', ' ').Replace('\r', ' ').Replace('\t', ' ').Replace('|', '/'); }
    public int Listed, Nameless;
    // After ReadMft, which learned the names of all folders.
    public void WriteTimes(string mft, string drive, string target) {
        using (var w = Packed(target))
        using (var fs = new FileStream(mft, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan)) {
            byte[] head = new byte[64]; if (fs.Read(head, 0, 64) < 64) return;
            int rs = (int)B.U32(head, 28); if (rs != 1024 && rs != 4096) rs = 1024;
            fs.Position = 0; byte[] r = new byte[rs];
            for (uint no = 0; ; no++) {
                int got = 0; while (got < rs) { int n = fs.Read(r, got, rs - got); if (n <= 0) break; got += n; }
                if (got < rs) break;
                if (B.U32(r, 0) != 0x454C4946) continue;
                try { TimesOf(r, rs, no, drive, w); } catch (ArgumentException) { } catch (IndexOutOfRangeException) { }
            }
        }
    }
    void TimesOf(byte[] r, int rs, uint no, string drive, StreamWriter w) {
        int uo = B.U16(r, 4), un = B.U16(r, 6);
        for (int i = 1; i < un && i * 512 <= rs; i++) { r[i * 512 - 2] = r[uo + 2 * i]; r[i * 512 - 1] = r[uo + 2 * i + 1]; }
        if (B.I64(r, 32) != 0) return;
        int flags = B.U16(r, 22); string name = null; uint parent = 0; byte space = 2; long size = 0; long[] a = new long[4], f = new long[4];
        for (int o = B.U16(r, 20); o + 24 <= rs;) {
            uint type = B.U32(r, o); int len = (int)B.U32(r, o + 4); if (type == 0xFFFFFFFF || len < 24 || o + len > rs) break;
            bool resident = r[o + 8] == 0; int c = resident ? o + B.U16(r, o + 20) : 0;
            if (type == 0x10 && resident) for (int i = 0; i < 4; i++) a[i] = Unix(B.I64(r, c + 8 * i));       // created, written, record changed, read
            else if (type == 0x30 && resident) {
                byte ns = r[c + 65];
                if (name == null || (space == 2 && ns != 2)) {
                    space = ns; name = Encoding.Unicode.GetString(r, c + 66, r[c + 64] * 2); parent = B.U32(r, c);
                    for (int i = 0; i < 4; i++) f[i] = Unix(B.I64(r, c + 8 + 8 * i));
                }
            } else if (type == 0x80 && r[o + 9] == 0 && (resident || B.I64(r, o + 16) == 0)) size = resident ? B.U32(r, o + 16) : B.I64(r, o + 48);
            o += len;
        }
        KeyValuePair<string, uint> more; long bytes; if (name == null && names.TryGetValue(no, out more)) { name = more.Key; parent = more.Value; }
        if (name == null) { Nameless++; return; }
        if (size == 0 && sizes.TryGetValue(no, out bytes)) size = bytes;
        string full = Line(drive + Full(parent, name)), gone = (flags & 1) == 0 ? " (deleted)" : "", kind = (flags & 2) != 0 ? "d/d" : "r/r";
        w.Write("0|" + full + gone + "|" + no + "|" + kind + "|0|0|" + size + "|" + a[3] + "|" + a[1] + "|" + a[2] + "|" + a[0] + "\n"); Listed++;
        if (f[0] != 0 && Math.Abs(f[0] - a[0]) > 2) w.Write("0|" + full + " ($FILE_NAME)" + gone + "|" + no + "|" + kind + "|0|0|" + size + "|" + f[3] + "|" + f[1] + "|" + f[2] + "|" + f[0] + "\n");
    }
    // Every finished change in the journal: time, what, name, and the name before a rename.
    public int ChangesListed;
    public void WriteJournal(string path, string drive, string target) {
        var old = new Dictionary<long, string>();
        using (var w = Packed(target))
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan)) {
            w.Write("time\twhat\tpath\tpath_before\n");
            byte[] b = new byte[4 << 20]; int have = 0, o = 0; bool end = false;
            while (true) {
                if (!end && have - o < 66000) {
                    Buffer.BlockCopy(b, o, b, 0, have - o); have -= o; o = 0;
                    while (have < b.Length) { int n = fs.Read(b, have, b.Length - have); if (n <= 0) { end = true; break; } have += n; }
                }
                if (o + 64 > have) break;
                uint len = B.U32(b, o); int major = B.U16(b, o + 4);
                if (len < 60 || len > 65536 || (major != 2 && major != 3) || o + len > have) { o += 8; continue; }
                int x = major == 2 ? 0 : 16; long id = B.I64(b, o + 8), t = B.I64(b, o + 32 + x);
                uint parent = B.U32(b, o + (major == 2 ? 16 : 24)), why = B.U32(b, o + 40 + x); int nl = B.U16(b, o + 56 + x), no = B.U16(b, o + 58 + x);
                if (no + nl > len) { o += 8; continue; }
                string name = Encoding.Unicode.GetString(b, o + no, nl); o += (int)((len + 7) & ~7u);
                if ((why & 0x1000) != 0 && (why & 0x2000) == 0) { if (old.Count > 500000) old.Clear(); old[id] = Full(parent, name); }
                if ((why & 0x80000000) == 0) continue;
                var what = new List<string>(); string was = null;
                if ((why & 0x100) != 0) what.Add("created");
                if ((why & 0x2000) != 0 && old.TryGetValue(id, out was)) { what.Add("renamed"); old.Remove(id); } else if ((why & 0x2000) != 0) what.Add("renamed");
                if ((why & 0x7) != 0) what.Add("written");
                if ((why & 0x70) != 0) what.Add("extra stream written");
                if ((why & 0x800) != 0) what.Add("permissions changed");
                if ((why & 0x8000) != 0) what.Add("times or attributes changed");
                if ((why & 0x200) != 0) what.Add("deleted");
                if (what.Count == 0) continue;
                w.Write(B.Time(t) + "\t" + string.Join(", ", what.ToArray()) + "\t" + Line(drive + Full(parent, name)) + "\t" + (was == null ? "" : Line(drive + was)) + "\n"); ChangesListed++;
            }
        }
    }
    // Without administrator rights there is no file table. Then the folders are walked the ordinary way, the
    // places an attacker can write to first, until the time is over. Reading a folder changes no file.
    public static int Walk(string drive, string target, int seconds, out string stopped) {
        var clock = System.Diagnostics.Stopwatch.StartNew(); int n = 0; stopped = ""; var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DateTime zero = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        using (var w = Packed(target)) {
            foreach (string first in new[] { "\\Users", "\\ProgramData", "\\Windows\\Temp", "\\Windows\\Tasks", "\\Windows\\System32", "\\Program Files", "\\Program Files (x86)", "\\" }) {
                var todo = new Stack<string>(); todo.Push(drive + first);
                while (todo.Count > 0) {
                    string dir = todo.Pop(); if (!done.Add(dir)) continue;
                    if (clock.Elapsed.TotalSeconds > seconds) { stopped = dir; return n; }
                    try {
                        foreach (FileSystemInfo i in new DirectoryInfo(dir).EnumerateFileSystemInfos()) {
                            bool folder = (i.Attributes & FileAttributes.Directory) != 0, link = (i.Attributes & FileAttributes.ReparsePoint) != 0;
                            var f = i as FileInfo; string full = i.FullName;
                            w.Write("0|" + Line(full) + "|0|" + (folder ? "d/d" : "r/r") + "|0|0|" + (f == null ? 0 : f.Length) + "|" + (long)(i.LastAccessTimeUtc - zero).TotalSeconds + "|" + (long)(i.LastWriteTimeUtc - zero).TotalSeconds + "|0|" + (long)(i.CreationTimeUtc - zero).TotalSeconds + "\n"); n++;
                            if (folder && !link) todo.Push(full);
                        }
                    } catch (UnauthorizedAccessException) { } catch (IOException) { } catch (System.Security.SecurityException) { } catch (ArgumentException) { }
                }
            }
        }
        return n;
    }

    // A file with many parts has its size or its name in a second record.
    readonly Dictionary<uint, long> sizes = new Dictionary<uint, long>(); readonly Dictionary<uint, KeyValuePair<string, uint>> names = new Dictionary<uint, KeyValuePair<string, uint>>();
    void Continued(byte[] r, int rs) {
        uint owner = B.U32(r, 32);
        for (int o = B.U16(r, 20); o + 24 <= rs;) {
            uint type = B.U32(r, o); int len = (int)B.U32(r, o + 4); if (type == 0xFFFFFFFF || len < 24 || o + len > rs) break;
            bool resident = r[o + 8] == 0; int c = resident ? o + B.U16(r, o + 20) : 0;
            if (type == 0x80 && r[o + 9] == 0) { if (resident) sizes[owner] = B.U32(r, o + 16); else if (B.I64(r, o + 16) == 0) sizes[owner] = B.I64(r, o + 48); }
            else if (type == 0x30 && resident && (r[c + 65] != 2 || !names.ContainsKey(owner))) {
                var n = new KeyValuePair<string, uint>(Encoding.Unicode.GetString(r, c + 66, r[c + 64] * 2), B.U32(r, c)); names[owner] = n;
                if ((B.U32(r, c + 56) & 0x10000000) != 0 && !dirs.ContainsKey(owner)) dirs[owner] = n;
            }
            o += len;
        }
    }

    class Ren { public long T; public string Kind; public uint Parent; public string Name; }
    public void ReadJournal(string path, DateTime sinceUtc, int limit) {
        long since = sinceUtc.ToFileTimeUtc(), first = 0, last = 0;
        var old = new Dictionary<long, string>(); var ren = new Dictionary<string, List<Ren>>(StringComparer.OrdinalIgnoreCase);
        var notes = new Dictionary<string, List<Ren>>(StringComparer.OrdinalIgnoreCase); var rows = new Queue<JournalRow>();
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan)) {
            byte[] b = new byte[4 << 20]; int have = 0, o = 0; bool end = false;
            while (true) {
                if (!end && have - o < 66000) {
                    Buffer.BlockCopy(b, o, b, 0, have - o); have -= o; o = 0;
                    while (have < b.Length) { int n = fs.Read(b, have, b.Length - have); if (n <= 0) { end = true; break; } have += n; }
                }
                if (o + 64 > have) break;
                uint len = B.U32(b, o); int major = B.U16(b, o + 4);
                if (len < 60 || len > 65536 || (major != 2 && major != 3) || o + len > have) { o += 8; continue; }
                int x = major == 2 ? 0 : 16; long id = B.I64(b, o + 8), t = B.I64(b, o + 32 + x);
                uint parent = B.U32(b, o + (major == 2 ? 16 : 24)), why = B.U32(b, o + 40 + x); int nl = B.U16(b, o + 56 + x), no = B.U16(b, o + 58 + x);
                if (no + nl > len) { o += 8; continue; }
                string name = Encoding.Unicode.GetString(b, o + no, nl); o += (int)((len + 7) & ~7u); JournalRecords++;
                if (first == 0) first = t; last = t;
                if ((why & 0x1000) != 0) { if (old.Count > 500000) old.Clear(); old[id] = name; }
                if ((why & 0x2000) != 0) {
                    string was; if (old.TryGetValue(id, out was)) {
                        old.Remove(id);
                        // report.xlsx -> report.xlsx.locked : an ending was added to the whole old name
                        if (name.Length > was.Length + 2 && name.StartsWith(was + ".", StringComparison.OrdinalIgnoreCase) && Ext(was) != "") {
                            string ext = name.Substring(was.Length); List<Ren> l;
                            if (ext.Length <= 40) { if (!ren.TryGetValue(ext, out l)) { if (ren.Count > 20000) ren.Clear(); ren[ext] = l = new List<Ren>(); } if (l.Count < 500000) l.Add(new Ren { T = t, Kind = Ext(was).ToLowerInvariant(), Parent = parent, Name = name }); }
                        }
                    }
                }
                string e = Ext(name).ToLowerInvariant();
                if ((why & 0x100) != 0 && (e == ".txt" || e == ".html" || e == ".hta" || e == ".rtf")) {
                    List<Ren> l; if (!notes.TryGetValue(name, out l)) { if (notes.Count > 100000) notes.Clear(); notes[name] = l = new List<Ren>(); } if (l.Count < 100000) l.Add(new Ren { T = t, Parent = parent });
                }
                bool known = Known.IsMatch(name);
                if (t >= since && (known || Exec.Contains(e)) && (why & 0x80000000) != 0 && (why & 0x2300) != 0) {
                    string what = (why & 0x200) != 0 ? "deleted" : (why & 0x2000) != 0 ? "renamed to this" : "created";
                    string full = Full(parent, name);
                    if (known || (InDrop(full) && !Package(full))) { rows.Enqueue(new JournalRow { Time = B.Time(t), Path = full, What = what }); if (rows.Count > limit) rows.Dequeue(); }
                }
            }
        }
        JournalFirst = B.Time(first); JournalLast = B.Time(last); Journal = new List<JournalRow>(rows);
        foreach (var kv in ren) {
            List<Ren> l = kv.Value; if (l.Count < 100) continue;
            long window = 6000000000L; int lo = 0, bestLo = 0, bestHi = -1;            // busiest ten minutes
            for (int hi = 0; hi < l.Count; hi++) { while (l[hi].T - l[lo].T > window) lo++; if (hi - lo > bestHi - bestLo) { bestLo = lo; bestHi = hi; } }
            if (bestHi - bestLo < 99) continue;
            var kinds = new HashSet<string>(); var folders = new HashSet<uint>(); int s = bestLo, z = bestHi;
            while (s > 0 && l[s].T - l[s - 1].T < window) s--; while (z < l.Count - 1 && l[z + 1].T - l[z].T < window) z++;
            for (int i = s; i <= z; i++) { kinds.Add(l[i].Kind); folders.Add(l[i].Parent); }
            string note = null; int nf = 0;
            foreach (var nk in notes) {
                var where = new HashSet<uint>(); foreach (Ren n in nk.Value) if (n.T >= l[s].T - window && n.T <= l[z].T + window && folders.Contains(n.Parent)) where.Add(n.Parent);
                if (where.Count > nf) { nf = where.Count; note = nk.Key; }
            }
            Bursts.Add(new RenameBurst { Extension = kv.Key, Files = z - s + 1, Folders = folders.Count, KindsOfFile = kinds.Count, First = B.Time(l[s].T), Last = B.Time(l[z].T),
                                         Example = Full(l[s].Parent, l[s].Name), NoteName = nf >= 3 ? note : null, NoteFolders = nf >= 3 ? nf : 0 });
        }
        Bursts.Sort(delegate(RenameBurst a, RenameBurst c) { return c.Files.CompareTo(a.Files); });
    }
}

// ---- SRUM: how much each program sent and received, by hour ----------------------------------
public class SrumRow { public string Program; public string UserSid; public long Sent; public long Received; public string First; public string Last; public long SentBusiestDay; public string BusiestDay; public int Hours; }
public static class Srum {
    const string D = "esent.dll";
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetGetDatabaseFileInfoW(string f, out int v, int cb, uint what);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetSetSystemParameterW(ref IntPtr i, IntPtr s, uint id, IntPtr v, string t);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetSetSystemParameterW(IntPtr none, IntPtr s, uint id, IntPtr v, string t);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetCreateInstanceW(out IntPtr i, string name);
    [DllImport(D)] static extern int JetInit(ref IntPtr i);
    [DllImport(D)] static extern int JetTerm(IntPtr i);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetBeginSessionW(IntPtr i, out IntPtr s, string u, string p);
    [DllImport(D)] static extern int JetEndSession(IntPtr s, uint g);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetAttachDatabaseW(IntPtr s, string f, uint g);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetDetachDatabaseW(IntPtr s, string f);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetOpenDatabaseW(IntPtr s, string f, string c, out uint db, uint g);
    [DllImport(D)] static extern int JetCloseDatabase(IntPtr s, uint db, uint g);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetOpenTableW(IntPtr s, uint db, string n, IntPtr p, uint cb, uint g, out IntPtr t);
    [DllImport(D)] static extern int JetCloseTable(IntPtr s, IntPtr t);
    [DllImport(D, CharSet = CharSet.Unicode)] static extern int JetGetTableColumnInfoW(IntPtr s, IntPtr t, string n, byte[] r, uint cb, uint level);
    [DllImport(D)] static extern int JetMove(IntPtr s, IntPtr t, int row, uint g);
    [DllImport(D)] static extern int JetRetrieveColumn(IntPtr s, IntPtr t, uint col, byte[] b, uint cb, out uint got, uint g, IntPtr x);

    static void Ok(int e, string what) { if (e < 0) throw new InvalidOperationException(what + " failed (database error " + e + ")"); }
    static uint Column(IntPtr s, IntPtr t, string n) { byte[] d = new byte[28]; d[0] = 28; Ok(JetGetTableColumnInfoW(s, t, n, d, 28, 0), "column " + n); return B.U32(d, 4); }
    static byte[] Get(IntPtr s, IntPtr t, uint c, byte[] buf, out int n) { uint got; int e = JetRetrieveColumn(s, t, c, buf, (uint)buf.Length, out got, 0, IntPtr.Zero); n = e < 0 || e == 1004 ? 0 : (int)Math.Min(got, buf.Length); return buf; }

    // `file` must be a working copy: opening a database can change it.
    public static List<SrumRow> Read(string file, string tempFolder) {
        int page; Ok(JetGetDatabaseFileInfoW(file, out page, 4, 17), "reading the page size");
        JetSetSystemParameterW(IntPtr.Zero, IntPtr.Zero, 64, (IntPtr)page, null);
        IntPtr inst, ses = IntPtr.Zero; Ok(JetCreateInstanceW(out inst, "hawk" + Guid.NewGuid().ToString("N")), "starting the reader");
        var rows = new Dictionary<string, SrumRow>(); var days = new Dictionary<string, long>(); var hours = new HashSet<string>();
        try {
            string dir = tempFolder.TrimEnd('\\') + "\\";
            JetSetSystemParameterW(ref inst, IntPtr.Zero, 0, IntPtr.Zero, dir); JetSetSystemParameterW(ref inst, IntPtr.Zero, 1, IntPtr.Zero, dir); JetSetSystemParameterW(ref inst, IntPtr.Zero, 2, IntPtr.Zero, dir);
            JetSetSystemParameterW(ref inst, IntPtr.Zero, 34, IntPtr.Zero, "Off"); JetSetSystemParameterW(ref inst, IntPtr.Zero, 50, (IntPtr)1, null);
            Ok(JetInit(ref inst), "starting the reader"); Ok(JetBeginSessionW(inst, out ses, null, null), "opening a session");
            uint db; Ok(JetAttachDatabaseW(ses, file, 1), "opening the database"); Ok(JetOpenDatabaseW(ses, file, null, out db, 1), "opening the database");
            var ids = new Dictionary<int, string>(); byte[] buf = new byte[65536]; int n; IntPtr t;
            Ok(JetOpenTableW(ses, db, "SruDbIdMapTable", IntPtr.Zero, 0, 4, out t), "the name table");
            uint cType = Column(ses, t, "IdType"), cIdx = Column(ses, t, "IdIndex"), cBlob = Column(ses, t, "IdBlob");
            for (int e = JetMove(ses, t, int.MinValue, 0); e >= 0 && ids.Count < 2000000; e = JetMove(ses, t, 1, 0)) {
                Get(ses, t, cType, buf, out n); int kind = n > 0 ? buf[0] : 0; Get(ses, t, cIdx, buf, out n); if (n < 4) continue; int id = BitConverter.ToInt32(buf, 0);
                Get(ses, t, cBlob, buf, out n); if (n == 0) { ids[id] = "[Windows recorded no program name]"; continue; }
                if (kind == 3) { try { ids[id] = new System.Security.Principal.SecurityIdentifier(buf, 0).Value; } catch (ArgumentException) { } } else ids[id] = B.Uni(buf, 0, n & ~1);
            }
            JetCloseTable(ses, t);
            Ok(JetOpenTableW(ses, db, "{973F5D5C-1D90-4944-BE8E-24B94231A174}", IntPtr.Zero, 0, 4, out t), "the network table");
            uint cTime = Column(ses, t, "TimeStamp"), cApp = Column(ses, t, "AppId"), cUser = Column(ses, t, "UserId"), cSent = Column(ses, t, "BytesSent"), cRecv = Column(ses, t, "BytesRecvd");
            for (int e = JetMove(ses, t, int.MinValue, 0); e >= 0; e = JetMove(ses, t, 1, 0)) {
                Get(ses, t, cTime, buf, out n); if (n < 8) continue; double od = BitConverter.ToDouble(buf, 0); if (!(od > 30000 && od < 80000)) continue; DateTime when = DateTime.SpecifyKind(DateTime.FromOADate(od), DateTimeKind.Utc);
                Get(ses, t, cApp, buf, out n); int app = n >= 4 ? BitConverter.ToInt32(buf, 0) : 0; Get(ses, t, cUser, buf, out n); int user = n >= 4 ? BitConverter.ToInt32(buf, 0) : 0;
                Get(ses, t, cSent, buf, out n); long sent = n >= 8 ? B.I64(buf, 0) : 0; Get(ses, t, cRecv, buf, out n); long recv = n >= 8 ? B.I64(buf, 0) : 0;
                if (sent < 0 || recv < 0 || sent > 1L << 50 || recv > 1L << 50) continue;
                string a, u; if (!ids.TryGetValue(app, out a)) a = "[unknown program " + app + "]"; if (!ids.TryGetValue(user, out u)) u = "";
                string key = a + "|" + u, iso = when.ToString("o"), day = when.ToString("yyyy-MM-dd"); SrumRow r;
                if (!rows.TryGetValue(key, out r)) rows[key] = r = new SrumRow { Program = a, UserSid = u, First = iso, Last = iso };
                r.Sent += sent; r.Received += recv; if (string.CompareOrdinal(iso, r.First) < 0) r.First = iso; if (string.CompareOrdinal(iso, r.Last) > 0) r.Last = iso;
                if (hours.Add(key + iso.Substring(0, 13))) r.Hours++;
                long d; days.TryGetValue(key + day, out d); days[key + day] = d += sent; if (d > r.SentBusiestDay) { r.SentBusiestDay = d; r.BusiestDay = day; }
            }
            JetCloseTable(ses, t); JetCloseDatabase(ses, db, 0); JetDetachDatabaseW(ses, file);
        } finally { if (ses != IntPtr.Zero) JetEndSession(ses, 0); JetTerm(inst); }
        var l = new List<SrumRow>(rows.Values); l.Sort(delegate(SrumRow a, SrumRow b) { return b.Sent.CompareTo(a.Sent); }); return l;
    }
}
}
