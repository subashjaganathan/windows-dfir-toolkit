// Raw evidence helpers: deleted-file recovery on NTFS, original file copies with long paths,
// and disk images. Compiled by Windows PowerShell itself (C# 5), nothing to install.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HawkRaw {

static class Win {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, byte[] buf, int len, out int read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long dist, out long np, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, int inLen, out long outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CopyFileExW(string from, string to, CopyStep step, IntPtr data, IntPtr cancel, uint flags);
    // 0 = go on, 1 = stop and remove what was written.
    public delegate uint CopyStep(long total, long done, long size, long doneOfStream, uint stream, uint why, IntPtr from, IntPtr to, IntPtr data);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileTime(SafeFileHandle h, ref long created, ref long accessed, ref long written);
    public static void SetTimes(string path, long created, long accessed, long written) {
        using (var h = CreateFileW(path, 0x100, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) if (!h.IsInvalid) SetFileTime(h, ref created, ref accessed, ref written);
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool SetFileAttributesW(string name, uint attr);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr FindFirstFileW(string name, out FindData d);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool FindNextFileW(IntPtr h, out FindData d);
    [DllImport("kernel32.dll")] public static extern bool FindClose(IntPtr h);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
    public struct FindData {
        public uint Attr; public long Created, Accessed, Written; public uint SizeHigh, SizeLow, R0, R1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Short;
        public long Size { get { return ((long)SizeHigh << 32) | SizeLow; } }
    }

    public static SafeFileHandle OpenRead(string path) {
        var h = CreateFileW(path, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("cannot open " + path + ": " + Why(Marshal.GetLastWin32Error()));
        return h;
    }
    public static string Why(int code) { return new System.ComponentModel.Win32Exception(code).Message; }
    public static int Read(SafeFileHandle h, long offset, byte[] buf, int len) {
        long np; if (!SetFilePointerEx(h, offset, out np, 0)) throw new IOException(Why(Marshal.GetLastWin32Error()));
        int done = 0;
        while (done < len) {
            int got; byte[] t = done == 0 ? buf : new byte[len - done];
            if (!ReadFile(h, t, len - done, out got, IntPtr.Zero)) throw new IOException(Why(Marshal.GetLastWin32Error()));
            if (got <= 0) break;
            if (done > 0) Array.Copy(t, 0, buf, done, got);
            done += got;
        }
        return done;
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)] struct Priv { public int Count; public long Luid; public int Attr; }
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string sys, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool none, ref Priv p, int len, IntPtr old, IntPtr oldLen);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    // Has no effect for an account that does not have the right.
    public static void BackupRight() {
        IntPtr t; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out t)) return;
        var p = new Priv { Count = 1, Attr = 2 };
        if (LookupPrivilegeValueW(null, "SeBackupPrivilege", out p.Luid)) AdjustTokenPrivileges(t, false, ref p, 0, IntPtr.Zero, IntPtr.Zero);
        CloseHandle(t);
    }
    public static string Time(long ft) { try { return ft > 0 && ft < 2650467743999999999L ? DateTime.FromFileTimeUtc(ft).ToString("o") : ""; } catch { return ""; } }
    public static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }
}

public class DeletedFile {
    public long Record; public string Path, CreatedUtc, ModifiedUtc, ChangedUtc, State, SavedAs, Sha256, Note; public long Size;
    internal ulong Parent; internal string Name; internal long Changed; internal int Tier, Seq;
}

// Files whose entry is still in the file table but marked as free. Their content is still on the disk until
// Windows gives the space to another file, or an SSD erases it.
public class Deleted {
    public List<DeletedFile> Files = new List<DeletedFile>();
    public int Whole, Part, Gone, NotTried, NameOnly; public long BytesSaved;
    // The copied change journal. It still has the name, the folder and the time of a deletion after the entry was given away.
    public string Journal; public int MaxNames = 100000;

    class Dir { public string Name; public ulong Parent; public int Seq; public bool Live; }
    readonly Dictionary<long, Dir> dirs = new Dictionary<long, Dir>();
    int bps, cluster, recSize; long clusters; byte[] map; SafeFileHandle vol;

    static string Q(string s) { s = s ?? ""; if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0) s = "'" + s; return "\"" + s.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\""; }
    public void WriteCsv(string path) {
        using (var w = new StreamWriter(path, false, new UTF8Encoding(true))) {
            w.WriteLine("Record,Path,Size,State,Note,CreatedUtc,ModifiedUtc,ChangedUtc,SavedAs,SHA256");
            foreach (var f in Files) w.WriteLine(string.Join(",", new[] { f.Record.ToString(), Q(f.Path), f.Size.ToString(), f.State, Q(f.Note), f.CreatedUtc, f.ModifiedUtc, f.ChangedUtc, Q(f.SavedAs), f.Sha256 }));
        }
    }

    static readonly HashSet<string> First = Set(".exe .dll .sys .scr .com .pif .cpl .ocx .ps1 .psm1 .bat .cmd .vbs .vbe .js .jse .wsf .hta .msi .lnk .iso .img .vhd .vhdx .jar .py .sh .php .asp .aspx .jsp .docm .xlsm .pptm .one .rar .zip .7z .cab .gz .tar .dmp .kirbi .pf .evtx .job .rdp .reg .inf .key .kdbx .url");
    static readonly HashSet<string> Second = Set(".doc .docx .xls .xlsx .ppt .pptx .pdf .rtf .txt .csv .eml .msg .pst .ost .xml .json .html .htm .log .ini .cfg .conf .db .sqlite .mdb .sql .bak .jpg .jpeg .png .ps .config .hve .dat");
    static HashSet<string> Set(string s) { return new HashSet<string>(s.Split(' '), StringComparer.OrdinalIgnoreCase); }
    static readonly string[] Noise = { "\\windows\\winsxs\\", "\\windows\\servicing\\", "\\windows\\softwaredistribution\\", "\\windows\\assembly\\", "\\inetcache\\", "\\cache\\", "\\cache_data\\", "\\code cache\\", "\\gpucache\\", "\\windowsapps\\", "\\cbstemp\\", "\\package cache\\", "\\node_modules\\" };

    static bool Fix(byte[] r, int bps) {
        if (!(r[0] == 'F' && r[1] == 'I' && r[2] == 'L' && r[3] == 'E')) return false;
        int o = BitConverter.ToUInt16(r, 4), n = BitConverter.ToUInt16(r, 6);
        if (n < 2 || o + n * 2 > r.Length) return false;
        for (int i = 1; i < n; i++) {
            int e = i * bps - 2; if (e + 2 > r.Length) break;
            if (r[e] != r[o] || r[e + 1] != r[o + 1]) return false;      // half-written record
            r[e] = r[o + i * 2]; r[e + 1] = r[o + i * 2 + 1];
        }
        return true;
    }
    class Attr { public uint Type; public int Off, Len; public bool NonResident; public string Name; public int Flags; }
    static IEnumerable<Attr> Attrs(byte[] r) {
        int off = BitConverter.ToUInt16(r, 0x14), used = Math.Min(r.Length, (int)BitConverter.ToUInt32(r, 0x18));
        while (off + 24 <= used) {
            uint t = BitConverter.ToUInt32(r, off); if (t == 0xFFFFFFFF) yield break;
            int len = (int)BitConverter.ToUInt32(r, off + 4); if (len < 24 || off + len > r.Length) yield break;
            int nl = r[off + 9], no = BitConverter.ToUInt16(r, off + 10);
            yield return new Attr { Type = t, Off = off, Len = len, NonResident = r[off + 8] != 0, Flags = BitConverter.ToUInt16(r, off + 12),
                                    Name = nl > 0 && no + nl * 2 <= len ? Encoding.Unicode.GetString(r, off + no, nl * 2) : "" };
            off += len;
        }
    }
    // {first cluster or -1, count}
    static List<long[]> Runs(byte[] r, Attr a) {
        var l = new List<long[]>(); int p = a.Off + BitConverter.ToUInt16(r, a.Off + 0x20), end = a.Off + a.Len; long lcn = 0;
        while (p < end && r[p] != 0) {
            int lb = r[p] & 15, ob = r[p] >> 4; p++;
            if (lb == 0 || lb > 8 || ob > 8 || p + lb + ob > end) throw new IOException("damaged cluster list");
            long n = 0, d = 0;
            for (int i = 0; i < lb; i++) n |= (long)r[p + i] << (8 * i);
            p += lb;
            if (ob > 0) { for (int i = 0; i < ob; i++) d |= (long)r[p + i] << (8 * i); if (ob < 8 && (r[p + ob - 1] & 0x80) != 0) d |= -1L << (8 * ob); lcn += d; }
            p += ob; l.Add(new[] { ob == 0 ? -1 : lcn, n });
        }
        return l;
    }
    readonly Dictionary<ulong, Dir> oldDirs = new Dictionary<ulong, Dir>();
    readonly Dictionary<ulong, DeletedFile> gone = new Dictionary<ulong, DeletedFile>();
    void ReadJournal() {
        if (Journal == null || !File.Exists(Journal)) return;
        var known = new HashSet<ulong>(); foreach (var f in Files) known.Add((ulong)f.Record | (ulong)(ushort)(f.Seq - 1) << 48);
        using (var fs = new FileStream(Journal, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.SequentialScan)) {
            var b = new byte[4 << 20]; int have = 0;
            while (true) {
                int n = fs.Read(b, have, b.Length - have); have += Math.Max(0, n); int p = 0;
                while (p + 60 <= have) {
                    uint len = BitConverter.ToUInt32(b, p); int nl = BitConverter.ToUInt16(b, p + 56), no = BitConverter.ToUInt16(b, p + 58);
                    if (len < 60 || len > 4096 || (len & 7) != 0 || BitConverter.ToUInt16(b, p + 4) != 2 || nl == 0 || no < 60 || no + nl > len) { p += 8; continue; }
                    if (p + len > have) break;
                    ulong id = BitConverter.ToUInt64(b, p + 8), parent = BitConverter.ToUInt64(b, p + 16); string name = Encoding.Unicode.GetString(b, p + no, nl);
                    if ((BitConverter.ToUInt32(b, p + 52) & 0x10) != 0) oldDirs[id] = new Dir { Name = name, Parent = parent };
                    else if ((BitConverter.ToUInt32(b, p + 40) & 0x200) != 0 && !known.Contains(id)) {
                        long t = BitConverter.ToInt64(b, p + 32);
                        gone[id] = new DeletedFile { Record = (long)(id & 0xFFFFFFFFFFFF), Name = name, Parent = parent, Changed = t, ChangedUtc = Win.Time(t), CreatedUtc = "", ModifiedUtc = "",
                                                     State = "name only", Note = "Windows has given its entry to another file. Name and time of deletion are from the change journal" };
                    }
                    p += (int)len;
                }
                if (n <= 0) break;
                Array.Copy(b, p, b, 0, have - p); have -= p;
            }
        }
    }
    string FullPath(DeletedFile f) {
        var parts = new List<string> { f.Name }; ulong p = f.Parent; int guard = 0;
        while ((long)(p & 0xFFFFFFFFFFFF) != 5 && guard++ < 128) {
            Dir d; int seq = (int)(p >> 48);
            // A deleted folder's number goes up by one. Any other number: the entry now belongs to something else.
            if (!dirs.TryGetValue((long)(p & 0xFFFFFFFFFFFF), out d) || (d.Live ? d.Seq != seq : d.Seq != seq + 1 && d.Seq != seq))
                if (!oldDirs.TryGetValue(p, out d)) { parts.Add("[folder unknown]"); break; }
            parts.Add(d.Name); p = d.Parent;
        }
        parts.Reverse(); return "\\" + string.Join("\\", parts.ToArray());
    }
    bool Used(long c) { return c < 0 || c >= clusters || (c >> 3) >= map.Length || (map[c >> 3] & (1 << (int)(c & 7))) != 0; }

    // device: \\.\C: (the live volume, so that space given away since is seen) or an image file. mft: the copied file table.
    public void Run(string device, string mft, string outDir, long perFile, long total, int maxFiles) {
        using (vol = Win.OpenRead(device)) {
            var boot = new byte[4096]; Win.Read(vol, 0, boot, 4096);
            if (Encoding.ASCII.GetString(boot, 3, 4) != "NTFS") throw new IOException("not an NTFS volume");
            bps = BitConverter.ToUInt16(boot, 11); int spc = boot[13]; if (spc > 128) spc = 1 << (256 - spc);
            cluster = bps * spc; clusters = BitConverter.ToInt64(boot, 0x28) / spc;
            sbyte c = (sbyte)boot[0x40]; recSize = c > 0 ? c * cluster : 1 << -c;
            using (var fs = new FileStream(mft, FileMode.Open, FileAccess.Read, FileShare.Read, 4 << 20, FileOptions.SequentialScan)) {
                ReadBitmap(fs); ReadTable(fs);
                try { ReadJournal(); } catch (IOException) { }
                var names = new List<DeletedFile>(gone.Values); gone.Clear();
                names.Sort(delegate(DeletedFile a, DeletedFile b) { return b.Changed.CompareTo(a.Changed); });
                if (names.Count > MaxNames) names.RemoveRange(MaxNames, names.Count - MaxNames);
                foreach (var f in names) f.Path = FullPath(f);
                foreach (var f in Files) { f.Path = FullPath(f); f.Tier = Tier(f); }
                dirs.Clear(); oldDirs.Clear();
                Files.Sort(delegate(DeletedFile a, DeletedFile b) { int x = a.Tier.CompareTo(b.Tier); return x != 0 ? x : b.Changed.CompareTo(a.Changed); });
                int tried = 0;
                foreach (var f in Files) {
                    if (tried >= maxFiles || BytesSaved >= total) { f.State = "not tried"; f.Note = "limit reached"; NotTried++; continue; }
                    tried++;
                    try { Recover(fs, f, outDir, perFile, total); }
                    catch (Exception e) { f.State = "not recovered"; f.Note = e.Message; }
                    if (f.State == "whole") Whole++; else if (f.State == "part") Part++; else if (f.State == "not tried") NotTried++; else Gone++;
                }
                NameOnly = names.Count; Files.AddRange(names);
            }
        }
    }
    void ReadBitmap(FileStream fs) {
        var r = new byte[recSize]; fs.Seek(6L * recSize, SeekOrigin.Begin); fs.Read(r, 0, recSize);
        if (!Fix(r, bps)) throw new IOException("the list of used clusters cannot be read");
        foreach (var a in Attrs(r)) if (a.Type == 0x80 && a.NonResident) {
            map = new byte[BitConverter.ToInt64(r, a.Off + 0x30)]; long at = 0;
            foreach (var run in Runs(r, a)) for (long i = 0; i < run[1] && at < map.Length; ) {
                int n = (int)Math.Min(run[1] - i, Math.Max(1, (4 << 20) / cluster)); var b = new byte[n * cluster];
                Win.Read(vol, (run[0] + i) * cluster, b, b.Length);
                Array.Copy(b, 0, map, at, Math.Min(b.Length, map.Length - at)); at += b.Length; i += n;
            }
            if (at < map.Length) break;
            return;
        }
        throw new IOException("the list of used clusters is incomplete");
    }
    void ReadTable(FileStream fs) {
        fs.Seek(0, SeekOrigin.Begin); var r = new byte[recSize]; long count = fs.Length / recSize;
        for (long i = 0; i < count; i++) {
            int got = 0; while (got < recSize) { int n = fs.Read(r, got, recSize - got); if (n <= 0) return; got += n; }
            if (i < 24 || BitConverter.ToInt64(r, 0x20) != 0 || !Fix(r, bps)) continue;
            int flags = BitConverter.ToUInt16(r, 0x16); bool live = (flags & 1) != 0, dir = (flags & 2) != 0;
            if (live && !dir) continue;
            string name = null; ulong parent = 0; int rank = -1; long cr = 0, mo = 0, ch = 0, size = 0;
            foreach (var a in Attrs(r)) {
                if (a.NonResident) { if (a.Type == 0x80 && a.Name == "" && BitConverter.ToInt64(r, a.Off + 16) == 0) size = BitConverter.ToInt64(r, a.Off + 0x30); continue; }
                int v = a.Off + BitConverter.ToUInt16(r, a.Off + 20), vl = (int)BitConverter.ToUInt32(r, a.Off + 16);
                if (vl < 0 || v + vl > r.Length) continue;
                if (a.Type == 0x10 && vl >= 32) { cr = BitConverter.ToInt64(r, v); mo = BitConverter.ToInt64(r, v + 8); ch = BitConverter.ToInt64(r, v + 16); }
                else if (a.Type == 0x30 && vl >= 66 && v + 66 + r[v + 64] * 2 <= r.Length) {
                    int k = r[v + 65] == 2 ? 0 : 1;                      // the short 8.3 name only when there is no other
                    if (k > rank) { rank = k; parent = BitConverter.ToUInt64(r, v); name = Encoding.Unicode.GetString(r, v + 66, r[v + 64] * 2); }
                } else if (a.Type == 0x80 && a.Name == "") size = vl;
            }
            if (name == null) continue;
            if (dir) { dirs[i] = new Dir { Name = name, Parent = parent, Seq = BitConverter.ToUInt16(r, 0x10), Live = live }; continue; }
            Files.Add(new DeletedFile { Record = i, Seq = BitConverter.ToUInt16(r, 0x10), Name = name, Parent = parent, Size = size, Changed = ch, CreatedUtc = Win.Time(cr), ModifiedUtc = Win.Time(mo), ChangedUtc = Win.Time(ch), Note = "" });
        }
    }
    static int Tier(DeletedFile f) {
        string p = f.Path.ToLowerInvariant(), e = Ext(f.Name);
        foreach (var n in Noise) if (p.Contains(n)) return 3;
        return First.Contains(e) ? 0 : Second.Contains(e) ? 1 : 2;
    }
    static string Ext(string n) { int i = n.LastIndexOf('.'); return i < 0 ? "" : n.Substring(i).ToLowerInvariant(); }
    static bool Starts(byte[] b, params int[] sig) { if (b.Length < sig.Length) return false; for (int i = 0; i < sig.Length; i++) if (b[i] != sig[i]) return false; return true; }
    // 1 fits the name, -1 does not, 0 cannot be told
    static int Header(string ext, byte[] b) {
        bool ok;
        switch (ext) {
            case ".exe": case ".dll": case ".sys": case ".scr": case ".ocx": case ".cpl": ok = Starts(b, 'M', 'Z'); break;
            case ".zip": case ".docx": case ".xlsx": case ".pptx": case ".docm": case ".xlsm": case ".pptm": case ".jar": ok = Starts(b, 'P', 'K'); break;
            case ".pdf": ok = Encoding.ASCII.GetString(b, 0, Math.Min(1024, b.Length)).Contains("%PDF"); break;
            case ".doc": case ".xls": case ".ppt": case ".msi": case ".msg": ok = Starts(b, 0xD0, 0xCF, 0x11, 0xE0); break;
            case ".png": ok = Starts(b, 0x89, 'P', 'N', 'G'); break;
            case ".jpg": case ".jpeg": ok = Starts(b, 0xFF, 0xD8); break;
            case ".rar": ok = Starts(b, 'R', 'a', 'r', '!'); break;
            case ".7z": ok = Starts(b, '7', 'z', 0xBC, 0xAF); break;
            case ".cab": ok = Starts(b, 'M', 'S', 'C', 'F'); break;
            case ".lnk": ok = Starts(b, 0x4C, 0, 0, 0); break;
            case ".evtx": ok = Starts(b, 'E', 'l', 'f', 'F'); break;
            case ".dmp": ok = Starts(b, 'M', 'D', 'M', 'P') || Starts(b, 'P', 'A', 'G', 'E'); break;
            default: return 0;
        }
        return ok ? 1 : -1;
    }
    void Recover(FileStream fs, DeletedFile f, string outDir, long perFile, long total) {
        var r = new byte[recSize]; fs.Seek(f.Record * recSize, SeekOrigin.Begin); fs.Read(r, 0, recSize); Fix(r, bps);
        Attr data = null; bool list = false;
        foreach (var a in Attrs(r)) { if (a.Type == 0x20) list = true; if (a.Type == 0x80 && a.Name == "" && data == null) data = a; }
        if (data == null) { f.State = "not recovered"; f.Note = list ? "file was in many pieces: use a disk image" : "no content is recorded"; return; }
        string clean = f.Name; foreach (char ch in System.IO.Path.GetInvalidFileNameChars()) clean = clean.Replace(ch, '_');
        if (clean.Length > 80) clean = clean.Substring(0, 60) + Ext(clean).Substring(0, Math.Min(12, Ext(clean).Length));
        string dest = System.IO.Path.Combine(outDir, f.Record + "_" + clean + ".deleted");     // the ending stops a double-click from starting it
        if (!data.NonResident) {
            int v = data.Off + BitConverter.ToUInt16(r, data.Off + 20), n = (int)BitConverter.ToUInt32(r, data.Off + 16);
            if (n == 0) { f.State = "empty"; f.Note = "the file had no content"; return; }
            if (n < 0 || v + n > r.Length) throw new IOException("damaged entry");
            var b = new byte[n]; Array.Copy(r, v, b, 0, n);
            Save(dest, f, delegate(Stream s) { s.Write(b, 0, n); }); f.State = "whole"; f.Note = "small file, kept in the file table"; return;
        }
        if ((data.Flags & 0x4000) != 0) { f.State = "not recovered"; f.Note = "encrypted by Windows (EFS)"; return; }
        if ((data.Flags & 0xFF) != 0) { f.State = "not recovered"; f.Note = "compressed by Windows: use a disk image"; return; }
        if (BitConverter.ToInt64(r, data.Off + 16) != 0) { f.State = "not recovered"; f.Note = "start of the file is not recorded"; return; }
        long size = BitConverter.ToInt64(r, data.Off + 0x30), valid = Math.Min(size, BitConverter.ToInt64(r, data.Off + 0x38));
        var runs = Runs(r, data); long have = 0, all = 0, taken = 0;
        foreach (var run in runs) {
            have += run[1]; if (run[0] < 0) continue;
            if (run[1] > clusters) throw new IOException("damaged cluster list");
            for (long i = 0; i < run[1]; i++) { all++; if (Used(run[0] + i)) taken++; }
        }
        if (size <= 0 || all == 0) { f.State = "empty"; f.Note = "no space was used"; return; }
        if (have * cluster < size) { f.State = "not recovered"; f.Note = "part of the cluster list is missing: use a disk image"; return; }
        if (taken == all) { f.State = "overwritten"; f.Note = "all of its space now belongs to other files"; return; }
        if (size > perFile) { f.State = "not tried"; f.Note = "larger than the limit per file"; return; }
        if (BytesSaved + size > total) { f.State = "not tried"; f.Note = "larger than what is left of the limit"; return; }
        long c0 = runs[0][0]; var head = new byte[cluster]; bool headKnown = c0 >= 0 && !Used(c0);
        if (headKnown) Win.Read(vol, c0 * cluster, head, cluster);
        int fits = headKnown ? Header(Ext(f.Name), head) : 0;
        if (fits < 0) {
            bool zero = true; foreach (byte x in head) if (x != 0) { zero = false; break; }
            f.State = "overwritten"; f.Note = zero ? "its space is empty (an SSD erases deleted files)" : "other data is there now"; return;
        }
        bool any = false;
        Save(dest, f, delegate(Stream s) {
            long left = size, pos = 0;
            foreach (var run in runs) for (long i = 0; i < run[1] && left > 0; ) {
                bool skip = run[0] < 0 || Used(run[0] + i); long n = 1, max = Math.Min(run[1] - i, Math.Max(1, (4 << 20) / cluster));
                while (n < max && (run[0] < 0 || Used(run[0] + i + n) == skip)) n++;
                var b = new byte[n * cluster]; if (!skip) Win.Read(vol, (run[0] + i) * cluster, b, b.Length);
                int w = (int)Math.Min(left, b.Length);
                if (pos + w > valid) for (long z = Math.Max(0, valid - pos); z < w; z++) b[z] = 0;     // never written by the file itself
                if (!any) for (int z = 0; z < w; z++) if (b[z] != 0) { any = true; break; }
                s.Write(b, 0, w); left -= w; pos += w; i += n;
            }
        });
        if (!any) { File.Delete(dest); BytesSaved -= size; f.SavedAs = f.Sha256 = null; f.State = "overwritten"; f.Note = "its space is empty (an SSD erases deleted files)"; return; }
        f.State = taken == 0 ? "whole" : "part";
        f.Note = (taken > 0 ? (100 * taken / all) + "% now belongs to other files and is filled with zeros. " : "") + (fits > 0 ? "start of the file fits its type" : "content could not be checked: it may hold later data");
    }
    void Save(string dest, DeletedFile f, Action<Stream> write) {
        long before; using (var sha = SHA256.Create()) {
            using (var o = new FileStream(dest, FileMode.Create, FileAccess.Write)) using (var c = new CryptoStream(o, sha, CryptoStreamMode.Write)) { write(c); c.FlushFinalBlock(); before = o.Length; }
            f.Sha256 = Win.Hex(sha.Hash);
        }
        // An antivirus may remove a recovered program at once.
        if (!File.Exists(dest)) throw new IOException("removed after saving, probably by the antivirus");
        BytesSaved += before; f.SavedAs = System.IO.Path.GetFileName(dest);
    }
}

public class CopiedFile {
    public string Source, SavedAs, CreatedUtc, ModifiedUtc, AccessedUtc, Error, Sha256, Already; public long Size; public bool LeftOut;
    internal long C, A, W;
}

// Shared by the copiers of all drives: what was taken already, how much, and what counts as a secret.
public class CopyState { public long Reserve; /* room that only files up to 1 MB may use: a few large ones must not push out many small ones */
    public long Bytes; public bool TimedOut, Cut; public DateTime Deadline = DateTime.MaxValue;
    public readonly Dictionary<string, string> Taken = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public System.Text.RegularExpressions.Regex Secret; public SealedTar Box;
}

// A tar file that is encrypted while it is written: nothing readable touches the evidence drive.
// Format of "openssl enc -aes-256-cbc -pbkdf2 -iter 600000" (SHA-256), so any computer can open it.
public class SealedTar : IDisposable {
    public const int Rounds = 600000; readonly Stream to; public int Files;
    static byte[] Key(string password, byte[] salt) {
        var res = new byte[48];
        using (var h = new HMACSHA256(new UTF8Encoding(false).GetBytes(password))) for (int b = 1; b <= 2; b++) {
            var s = new byte[salt.Length + 4]; salt.CopyTo(s, 0); s[s.Length - 1] = (byte)b;
            byte[] u = h.ComputeHash(s), t = (byte[])u.Clone();
            for (int i = 1; i < Rounds; i++) { u = h.ComputeHash(u); for (int k = 0; k < 32; k++) t[k] ^= u[k]; }
            Array.Copy(t, 0, res, (b - 1) * 32, b == 1 ? 32 : 16);
        }
        return res;
    }
    static Aes Cipher(byte[] k) { var a = Aes.Create(); a.KeySize = 256; a.Mode = CipherMode.CBC; a.Padding = PaddingMode.PKCS7; var key = new byte[32]; var iv = new byte[16]; Array.Copy(k, 0, key, 0, 32); Array.Copy(k, 32, iv, 0, 16); a.Key = key; a.IV = iv; return a; }
    public SealedTar(string path, string password) {
        var salt = new byte[8]; using (var g = RandomNumberGenerator.Create()) g.GetBytes(salt);
        var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 20);
        f.Write(Encoding.ASCII.GetBytes("Salted__"), 0, 8); f.Write(salt, 0, 8);
        to = new CryptoStream(f, Cipher(Key(password, salt)).CreateEncryptor(), CryptoStreamMode.Write);
    }
    static void Num(byte[] h, int at, int len, long v) { var s = Convert.ToString(v, 8).PadLeft(len - 1, '0'); Encoding.ASCII.GetBytes(s, 0, len - 1, h, at); }
    void Header(byte[] name, long size, long time, char type) {
        var h = new byte[512]; Array.Copy(name, 0, h, 0, Math.Min(100, name.Length));
        Num(h, 100, 8, 256); Num(h, 108, 8, 0); Num(h, 116, 8, 0); Num(h, 124, 12, size); Num(h, 136, 12, Math.Max(0, time)); h[156] = (byte)type;
        Encoding.ASCII.GetBytes("ustar  ", 0, 7, h, 257);
        for (int i = 148; i < 156; i++) h[i] = 32; int sum = 0; foreach (var b in h) sum += b; Num(h, 148, 7, sum); h[154] = 0;
        to.Write(h, 0, 512);
    }
    void Pad(long size) { int n = (int)((512 - size % 512) % 512); to.Write(new byte[n], 0, n); }
    // The size is fixed before the content: a file that changes meanwhile is cut or filled with zeros.
    public string Add(string name, Stream from, long size, DateTime time) {
        var n = Encoding.UTF8.GetBytes(name.Replace('\\', '/').Replace(":", "").TrimStart('/')); long t = (long)(time - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        if (n.Length > 99) { Header(Encoding.ASCII.GetBytes("././@LongLink"), n.Length + 1, 0, 'L'); to.Write(n, 0, n.Length); to.WriteByte(0); Pad(n.Length + 1); }
        Header(n, size, t, '0'); var buf = new byte[1 << 20]; long left = size;
        using (var sha = SHA256.Create()) {
            while (left > 0) {
                int got = 0; try { got = from.Read(buf, 0, (int)Math.Min(buf.Length, left)); } catch (IOException) { }
                if (got <= 0) { while (left > 0) { Array.Clear(buf, 0, buf.Length); int z = (int)Math.Min(buf.Length, left); to.Write(buf, 0, z); left -= z; } Pad(size); throw new IOException("only a part could be read"); }
                to.Write(buf, 0, got); sha.TransformBlock(buf, 0, got, null, 0); left -= got;
            }
            Pad(size); sha.TransformFinalBlock(new byte[0], 0, 0); Files++; return Win.Hex(sha.Hash);
        }
    }
    public void Dispose() { to.Write(new byte[1024], 0, 1024); to.Dispose(); }
    public static void Open(string sealedFile, string tar, string password) {
        using (var f = File.OpenRead(sealedFile)) {
            var h = new byte[16]; if (f.Read(h, 0, 16) != 16 || Encoding.ASCII.GetString(h, 0, 8) != "Salted__") throw new IOException("this is not a sealed file of the toolkit");
            var salt = new byte[8]; Array.Copy(h, 8, salt, 0, 8);
            using (var c = new CryptoStream(f, Cipher(Key(password, salt)).CreateDecryptor(), CryptoStreamMode.Read)) using (var o = new FileStream(tar, FileMode.CreateNew)) c.CopyTo(o, 1 << 20);
        }
    }
}

// Copies files below a root (a shadow copy device or \\?\C:) with their times. Links are never followed.
public class Copier {
    readonly string root, dest, tag; int odd; readonly CopyState st;
    public long Bytes { get { return st.Bytes; } }
    public Copier(string root, string dest, string tag) : this(root, dest, tag, new CopyState()) { }
    public Copier(string root, string dest, string tag, CopyState state) { Win.BackupRight(); this.root = root.TrimEnd('\\'); this.dest = dest; this.tag = tag; st = state; }
    bool Late() { if (DateTime.UtcNow < st.Deadline) return false; st.TimedOut = true; return true; }

    static IEnumerable<Win.FindData> List(string pattern) {
        Win.FindData d; IntPtr h = Win.FindFirstFileW(pattern, out d);
        if (h == new IntPtr(-1)) {
            int e = Marshal.GetLastWin32Error(); if (e != 2 && e != 3 && e != 18) throw new IOException(Win.Why(e));
            yield break;
        }
        try { do { if (d.Name != "." && d.Name != "..") yield return d; } while (Win.FindNextFileW(h, out d)); } finally { Win.FindClose(h); }
    }
    static bool IsLink(Win.FindData d) { return (d.Attr & 1024) != 0 && (d.R0 == 0xA0000003 || d.R0 == 0xA000000C); }
    // Is there a folder with this name pattern? An unreadable parent counts as "no": Find reports it.
    public bool HasFolder(string pattern) { try { return Has("", pattern.Trim('\\').Split('\\'), 0); } catch (IOException) { return false; } }
    bool Has(string rel, string[] parts, int at) {
        foreach (var d in List(root + rel + "\\" + parts[at])) if ((d.Attr & 16) != 0 && !IsLink(d) && (at == parts.Length - 1 || Has(rel + "\\" + d.Name, parts, at + 1))) return true;
        return false;
    }
    // Names, sizes and dates of files with one of these endings, wherever they are.
    public List<CopiedFile> Look(string[] endings, int max, string notBelow) {
        var l = new List<CopiedFile>(); var todo = new Stack<string>(); todo.Push("");
        while (todo.Count > 0 && l.Count < max && !Late()) {
            string rel = todo.Pop();
            try {
                foreach (var d in List(root + rel + "\\*")) {
                    if (IsLink(d)) continue; string p = rel + "\\" + d.Name;
                    if ((d.Attr & 16) != 0) { if (notBelow == null || !(tag + p).Equals(notBelow, StringComparison.OrdinalIgnoreCase)) todo.Push(p); continue; }
                    foreach (var e in endings) if (d.Name.EndsWith(e, StringComparison.OrdinalIgnoreCase)) {
                        string who; st.Taken.TryGetValue(tag + p, out who);
                        l.Add(new CopiedFile { Source = tag + p, Size = d.Size, CreatedUtc = Win.Time(d.Created), ModifiedUtc = Win.Time(d.Written), AccessedUtc = Win.Time(d.Accessed), Already = who }); break;
                    }
                }
            } catch (IOException) { }
        }
        if (l.Count >= max) st.Cut = true;
        return l;
    }
    // pattern: \-separated, * and ? in any part; ** is any number of folders, as last part everything below.
    void Find(string rel, string[] parts, int at, int max, List<CopiedFile> to) {
        if (to.Count >= max) { st.Cut = true; return; }
        if (Late()) return;
        string part = parts[at]; bool last = at == parts.Length - 1, deep = part == "**";
        if (deep && !last) Find(rel, parts, at + 1, max, to);
        IEnumerator<Win.FindData> it = List(root + rel + "\\" + (deep ? "*" : part)).GetEnumerator();
        while (true) {
            try { if (!it.MoveNext()) break; }
            catch (IOException e) { to.Add(new CopiedFile { Source = rel + "\\" + part, Error = "folder cannot be read: " + e.Message }); break; }
            var d = it.Current; bool dir = (d.Attr & 16) != 0; string p = rel + "\\" + d.Name;
            // Only real links are skipped. Cloud files and compressed system files carry the same mark.
            if (IsLink(d)) continue;
            if (dir) { if (deep) Find(p, parts, at, max, to); else if (!last) Find(p, parts, at + 1, max, to); }
            else if (last) {
                if (to.Count >= max) { st.Cut = true; return; }
                var f = new CopiedFile { Source = p, Size = d.Size, CreatedUtc = Win.Time(d.Created), ModifiedUtc = Win.Time(d.Written), AccessedUtc = Win.Time(d.Accessed), C = d.Created, A = d.Accessed, W = d.Written };
                // Not on this computer: opening it would download it.
                if ((d.Attr & 0x00400000) != 0 || (d.Attr & 0x1000) != 0) f.Error = "only in the cloud: not downloaded";
                to.Add(f);
            }
        }
    }
    // An administrator may read every file for a backup, also those that only Windows itself can open.
    static FileStream OpenBackup(string from) {
        var h = Win.CreateFileW(from, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid) { int e = Marshal.GetLastWin32Error(); h.Dispose(); throw new System.ComponentModel.Win32Exception(e); }
        return new FileStream(h, FileAccess.Read);
    }
    bool Backup(string from, string to) {
        try {
            using (var i = OpenBackup(from)) using (var o = new FileStream(to, FileMode.Create, FileAccess.Write)) {
                var b = new byte[1 << 20]; int n; while ((n = i.Read(b, 0, b.Length)) > 0) { if (Late()) throw new IOException("time"); o.Write(b, 0, n); }
            }
            return true;
        } catch { try { File.Delete(to); } catch { } return false; }
    }
    // In use, or a short fault of the disk or the network: worth a second try.
    static bool Again(int e) { return e == 21 || e == 23 || e == 32 || e == 33 || e == 55 || e == 59 || e == 64 || e == 121 || e == 1117; }
    int One(string from, string to) {
        Win.CopyStep step = delegate { return Late() ? 1u : 0u; };
        for (int turn = 0; ; turn++) {
            if (Win.CopyFileExW(from, "\\\\?\\" + to, step, IntPtr.Zero, IntPtr.Zero, 0)) { GC.KeepAlive(step); return 0; }
            int e = Marshal.GetLastWin32Error();
            if (e == 5 && Backup(from, to)) return 0;
            if (turn > 0 || !Again(e)) return e;
            System.Threading.Thread.Sleep(400);
        }
    }
    public List<CopiedFile> Copy(string pattern, int maxFiles, long perFile, long budget, string suffix) { return Copy(pattern, maxFiles, perFile, budget, suffix, "yes"); }
    // who: what is written down as the taker, for later patterns that find the same file.
    public List<CopiedFile> Copy(string pattern, int maxFiles, long perFile, long budget, string suffix, string who) {
        var l = new List<CopiedFile>(); Find("", pattern.Trim('\\').Split('\\'), 0, maxFiles, l);
        foreach (var f in l) {
            string full = tag + f.Source, before; long size = f.Size;
            if (st.Taken.TryGetValue(full, out before)) { f.Already = before; f.Error = null; f.Source = full; continue; }
            bool secret = st.Secret != null && st.Secret.IsMatch(full);
            if (f.Error != null) { }
            else if (secret && st.Box == null) { f.LeftOut = true; f.Error = "may hold passwords or keys: only listed"; }
            else if (size > perFile) f.Error = "larger than the limit per file";
            else if (st.Bytes + size > budget - (size > 1048576 ? st.Reserve : 0)) f.Error = "no room left for it";
            else if (Late()) f.Error = "time limit reached";
            else if (secret) {
                try { using (var i = OpenBackup(root + f.Source)) f.Sha256 = st.Box.Add(full, i, size, DateTime.FromFileTimeUtc(Math.Max(0, f.W))); f.SavedAs = "(sealed) " + full; st.Bytes += size; }
                catch (Exception e) { f.Error = e.Message; }
            }
            else {
                string rel = tag.TrimEnd(':') + f.Source + suffix;
                // Longer paths would break the tools that hash and pack the evidence.
                if (dest.Length + rel.Length > 235) { string n = System.IO.Path.GetFileName(f.Source); rel = tag.TrimEnd(':') + "\\_long_paths\\" + (++odd) + "_" + (n.Length > 60 ? n.Substring(n.Length - 60) : n) + suffix; }
                string to = dest + "\\" + rel;
                try {
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(to));
                    int e = One(root + f.Source, to);
                    if (e != 0) f.Error = e == 1235 ? "time limit reached" : Win.Why(e);
                    else {
                        Win.SetFileAttributesW("\\\\?\\" + to, 0x80);
                        using (var sha = SHA256.Create()) using (var i = new FileStream(to, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20)) f.Sha256 = Win.Hex(sha.ComputeHash(i));
                        Win.SetTimes("\\\\?\\" + to, f.C, f.A, f.W);
                        f.SavedAs = rel; st.Bytes += size;
                    }
                } catch (Exception e) { f.Error = e.Message; }
            }
            f.Source = full; if (f.SavedAs != null) st.Taken[full] = who;
        }
        return l;
    }
}

// Sector copy of a disk or volume. Unreadable places are filled with zeros and written down.
public class DiskImage : IDisposable {
    readonly SafeFileHandle src; readonly FileStream dst; readonly SHA256 sha = SHA256.Create();
    public readonly long Length; public long Done; public string Sha256; public List<string> BadAreas = new List<string>();
    public static long Size(SafeFileHandle h) { long n; int r; return Win.DeviceIoControl(h, 0x7405C, IntPtr.Zero, 0, out n, 8, out r, IntPtr.Zero) ? n : -1; }
    public DiskImage(string source, string target) {
        src = Win.OpenRead(source); Length = Size(src);
        if (Length < 0 && File.Exists(source)) Length = new FileInfo(source).Length;
        if (Length <= 0) throw new IOException("the size of " + source + " is unknown");
        dst = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 20);
    }
    public bool Step(int blocks) {
        const int big = 4 << 20;
        for (; blocks > 0 && Done < Length; blocks--) {
            int n = (int)Math.Min(big, Length - Done); var b = new byte[n];
            try { if (Win.Read(src, Done, b, n) != n) throw new IOException("short read"); }
            catch (IOException) {
                b = new byte[n];
                for (int i = 0; i < n; i += 4096) {
                    int k = Math.Min(4096, n - i); var s = new byte[k];
                    try { if (Win.Read(src, Done + i, s, k) == k) { Array.Copy(s, 0, b, i, k); continue; } } catch (IOException) { }
                    if (BadAreas.Count < 10000) BadAreas.Add((Done + i) + "+" + k);
                }
            }
            sha.TransformBlock(b, 0, n, null, 0); dst.Write(b, 0, n); Done += n;
        }
        return Done < Length;
    }
    public void Finish() { sha.TransformFinalBlock(new byte[0], 0, 0); Sha256 = Win.Hex(sha.Hash); dst.Flush(true); dst.Dispose(); }
    public void Dispose() { src.Dispose(); dst.Dispose(); sha.Dispose(); }
}
}
