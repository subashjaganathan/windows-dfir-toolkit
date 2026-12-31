// Builds the data of the viewer (OPEN-RESULT.html) from a finished collection, on computers without Python.
// Tools\hawk_view.py does the same in Python and describes the format; test\Test-View.ps1 compares both.
// The evidence is only read. C# 5, as Windows PowerShell 5.1 compiles it.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Xml;

namespace HawkView
{
    using Row = Dictionary<string, object>;

    static class Js
    {
        public static void Str(StringBuilder b, string s, bool ascii)
        {
            b.Append('"');
            foreach (char c in s ?? "")
            {
                if (c == '"' || c == '\\') b.Append('\\').Append(c);
                else if (c == '\n') b.Append("\\n");
                else if (c == '\t') b.Append("\\t");
                else if (c < 32 || c >= 0xD800 && c < 0xE000 || c >= 0xFFFE || ascii && c > 126 || c == 0x2028 || c == 0x2029) b.Append("\\u").Append(((int)c).ToString("x4"));
                else b.Append(c);
            }
            b.Append('"');
        }
        public static string Str(string s) { var b = new StringBuilder(); Str(b, s, true); return b.ToString(); }
        // One value of the index file: plain characters only.
        public static void Any(StringBuilder b, object v)
        {
            var d = v as IDictionary; var l = v as IEnumerable;
            if (v == null) b.Append("\"\"");
            else if (v is string) Str(b, (string)v, true);
            else if (v is bool) b.Append((bool)v ? "true" : "false");
            else if (d != null) { b.Append('{'); bool first = true; foreach (DictionaryEntry e in d) { if (!first) b.Append(','); first = false; Str(b, e.Key.ToString(), true); b.Append(':'); Any(b, e.Value); } b.Append('}'); }
            else if (l != null) { b.Append('['); bool first = true; foreach (object x in l) { if (!first) b.Append(','); first = false; Any(b, x); } b.Append(']'); }
            else b.Append(Convert.ToString(v, CultureInfo.InvariantCulture));
        }
    }

    class Table
    {
        public string Id, Name, Path, File; public List<string> Cols; public int Rows, Parts, Size;
        readonly string folder; readonly StringBuilder held = new StringBuilder("["); int n;
        public Table(string folder, int number, string name, string path, string file, List<string> cols, int size) { this.folder = folder; Id = "a" + number; Name = name; Path = path; File = file; Cols = cols; Size = size; }
        public void Add(params object[] row)
        {
            if (n++ > 0) held.Append(',');
            held.Append('[');
            for (int i = 0; i < Cols.Count; i++)
            {
                if (i > 0) held.Append(',');
                object v = i < row.Length ? View.Cell(row[i]) : "";
                if (v is string) Js.Str(held, (string)v, false); else held.Append(Convert.ToString(v, CultureInfo.InvariantCulture));
            }
            held.Append(']'); Rows++;
            if (n == Size) Flush();
        }
        public void Flush()
        {
            if (n == 0) return;
            View.Pack(folder, Id + "_" + ++Parts, held.Append(']').ToString());
            held.Clear().Append('['); n = 0;
        }
        public object Info() { return new Dictionary<string, object> { { "id", Id }, { "name", Name }, { "path", Path }, { "file", File }, { "cols", Cols }, { "rows", Rows }, { "parts", Parts }, { "size", Size } }; }
    }

    // The lines of the timeline go to one file for each day or month first. So the whole list is never in memory.
    class Line
    {
        const int Size = 4000;
        readonly string temp; readonly DateTime end;
        readonly Dictionary<string, StreamWriter> open = new Dictionary<string, StreamWriter>();
        readonly Dictionary<string, int> kinds = new Dictionary<string, int>(), labels = new Dictionary<string, int>(), files = new Dictionary<string, int>();
        readonly Dictionary<string, object> counts = new Dictionary<string, object>();
        public int Total;
        public Line(string temp, DateTime end) { this.temp = temp; this.end = end; Directory.CreateDirectory(temp); }
        static int Number(Dictionary<string, int> d, string v) { int n; if (!d.TryGetValue(v, out n)) d[v] = n = d.Count; return n; }
        public void Add(DateTime t, string kind, string label, string file, string place, string user, string text, bool unsure = false)
        {
            if (t.Year < 1990 || t.Year > 2100) return;
            string time = t.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
            string bucket = t > end.AddDays(-60) && t < end.AddDays(5) ? time.Substring(0, 10) : t > end.AddYears(-3) ? time.Substring(0, 7) : time.Substring(0, 4);
            if (text.Length > 900) text = text.Substring(0, 900);
            var b = new StringBuilder(text.Length + 160).Append("[\"").Append(time).Append("\",");
            lock (this)
            {
                b.Append(Number(kinds, kind)).Append(',').Append(Number(labels, label)).Append(',').Append(Number(files, file)).Append(',');
                Js.Str(b, place, false); b.Append(','); Js.Str(b, user, false); b.Append(','); Js.Str(b, text, false); b.Append(unsure ? ",1]" : "]");
                object c; counts[kind] = counts.TryGetValue(kind, out c) ? (int)c + 1 : 1; Total++;
                StreamWriter w;
                if (!open.TryGetValue(bucket, out w)) open[bucket] = w = new StreamWriter(new GZipStream(new FileStream(Path.Combine(temp, bucket), FileMode.Create), CompressionLevel.Fastest), new UTF8Encoding(false));
                w.WriteLine(b.ToString());
            }
        }
        public Dictionary<string, object> Finish(string folder, int days, int programDays)
        {
            foreach (var w in open.Values) w.Dispose();
            var parts = new List<object>(); var perDay = new Dictionary<string, object>(); var held = new List<string>();
            Action flush = () => { if (held.Count == 0) return; View.Pack(folder, "t" + (parts.Count + 1), "[" + string.Join(",", held) + "]"); parts.Add(new[] { held[0].Substring(2, 20), held[held.Count - 1].Substring(2, 20) }); held.Clear(); };
            // A bucket for a month ends before the buckets of its last days begin: the names sort by their first day.
            foreach (string name in open.Keys.OrderBy(k => (k + "-01-01").Substring(0, 10), StringComparer.Ordinal).ThenBy(k => k.Length))
            {
                var lines = new List<string>();
                using (var r = new StreamReader(new GZipStream(File.OpenRead(Path.Combine(temp, name)), CompressionMode.Decompress), Encoding.UTF8)) { string s; while ((s = r.ReadLine()) != null) lines.Add(s); }
                lines.Sort(StringComparer.Ordinal);
                foreach (string s in lines) { string day = s.Substring(2, 10); object c; perDay[day] = perDay.TryGetValue(day, out c) ? (int)c + 1 : 1; held.Add(s); if (held.Count == Size) flush(); }
                File.Delete(Path.Combine(temp, name));
            }
            flush();
            return new Dictionary<string, object> { { "rows", Total }, { "size", Size }, { "parts", parts }, { "days", perDay }, { "counts", counts }, { "file_days", days }, { "program_days", programDays },
                { "kinds", kinds.Keys.ToList() }, { "labels", labels.Keys.ToList() }, { "files", files.Keys.ToList() } };
        }
    }

    // Reads browser histories with the database library that Windows 10 and newer bring along.
    static class Lite
    {
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_open_v2(byte[] name, out IntPtr db, int flags, IntPtr vfs);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr st, IntPtr tail);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_step(IntPtr st);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern IntPtr sqlite3_column_text(IntPtr st, int i);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_column_bytes(IntPtr st, int i);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_finalize(IntPtr st);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_close(IntPtr db);
        static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
        public static bool Here { get { try { sqlite3_finalize(IntPtr.Zero); return true; } catch (DllNotFoundException) { return false; } catch (EntryPointNotFoundException) { return false; } } }
        // Rows of a query, or null when the database has no such tables.
        public static List<string[]> Read(string file, string sql, int cols)
        {
            IntPtr db, st; var rows = new List<string[]>();
            try
            {
                if (sqlite3_open_v2(Z(file), out db, 2, IntPtr.Zero) != 0) { sqlite3_close(db); return null; }     // 2: read and write, on a copy, so that the side file with the newest pages is read too
                try
                {
                    if (sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero) != 0) return null;
                    while (sqlite3_step(st) == 100 && rows.Count < 2000000)
                    {
                        var r = new string[cols];
                        for (int i = 0; i < cols; i++) { IntPtr p = sqlite3_column_text(st, i); int n = sqlite3_column_bytes(st, i); var b = new byte[p == IntPtr.Zero ? 0 : n]; if (b.Length > 0) Marshal.Copy(p, b, 0, b.Length); r[i] = Encoding.UTF8.GetString(b); }
                        rows.Add(r);
                    }
                    sqlite3_finalize(st);
                }
                finally { sqlite3_close(db); }
            }
            catch (DllNotFoundException) { return null; }
            return rows;
        }
    }

    public class View
    {
        const int TableRows = 2000, FileRows = 10000, MostCell = 4000;
        static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        const RegexOptions I = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        static readonly Regex Aside = new Regex(@"^(ChainOfCustody|metadata|ArtifactType|Hostname|CollectedAt\w*|CollectionTime|GeneratedAt|ToolVersion|OutputDirectory)$", I);
        static readonly Regex When = new Regex(@"(utc|time|date|created|modified|accessed|changed|written|first|last|start|seen|joined|opened|deleted|expires|logon|install|boot)", I);
        static readonly Regex Now = new Regex(@"^(CollectionTime|CollectedAt\w*|GeneratedAt|UtcNow|ParentStartTime|ShownCreatedUtc|timestamp|NextRunTime|\w*Expir\w*|PasswordChangeable\w*)$", I);
        static readonly Regex Stamp = new Regex(@"^\s*(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?", RegexOptions.CultureInvariant);
        static readonly Regex NotTimed = new Regex(@"^(Collection_Report|Evidence_|Path_List|PATHS|Raw_Artifacts|MFT_USN|Registry_Hive_Export|EventLogs_Raw|Timeline|Risk_Findings|Correlation_|IOC|IndicatorMatch|Collector_Footprint|Security_EventLog|System_EventLog|PowerShell_EventLog|Logon_Sessions|Log_Rules|EventTimes)", I);
        static readonly Regex NotShown = new Regex(@"^(Collection_Report|Collector_Footprint|Evidence_(Manifest|Package))|\.hash\.json$|\.sha256\.json$", I);
        static readonly Regex Carrier = new Regex(@"\.(exe|dll|sys|scr|com|pif|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|lnk|iso|img|jar|docm|xlsm|zip|7z|rar|sh|py|pl|php|jsp|jspx|asp|aspx|ashx|so|ko|elf|cgi|service|timer)$", I);
        static readonly Regex Home = new Regex(@"^(?:[a-z]:)?[\\/](?:users|home)[\\/]([^\\/]+)[\\/]", I);
        static readonly HashSet<string> LeaveOut = new HashSet<string> { "EventID", "Channel", "Computer", "Version", "Level", "Task", "Opcode", "Keywords", "EventRecordID" };
        static readonly string[] UserKeys = { "TargetUserName", "SubjectUserName", "User", "UserName", "user", "username", "Owner", "acct", "account", "Username", "suser" };

        readonly string root, folder; readonly Action<string> say; readonly int days, programDays;
        readonly List<Table> tables = new List<Table>(); readonly List<object> items = new List<object>(); readonly List<string> notes = new List<string>();
        readonly Dictionary<string, object> about = new Dictionary<string, object>();
        readonly List<object[]> programs = new List<object[]>(), sockets = new List<object[]>();
        Line line; DateTime end; bool lists, events; string host = "", caseNo = "";

        public static void Build(string root, string folder, int days, Action<string> say) { new View(root, folder, days, say).Run(); }
        View(string root, string folder, int days, Action<string> say) { this.root = root.TrimEnd('\\', '/'); this.folder = folder; this.days = days; programDays = Math.Max(365, days); this.say = say; }

        internal static void Pack(string folder, string name, string json)
        {
            var m = new MemoryStream(); var raw = new UTF8Encoding(false).GetBytes(json);
            using (var z = new GZipStream(m, CompressionLevel.Optimal, true)) z.Write(raw, 0, raw.Length);
            File.WriteAllText(Path.Combine(folder, name + ".hawk"), "HAWK_PART(\"" + name + "\",\"" + Convert.ToBase64String(m.GetBuffer(), 0, (int)m.Length) + "\");", new ASCIIEncoding());
        }

        static string Cut(string s, int n) { return s.Length > n ? s.Substring(0, n) : s; }
        static bool Empty(object v) { return v == null || v is string && (string)v == "" || v is ICollection && ((ICollection)v).Count == 0; }
        static string Iso(DateTime t) { return t.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture); }
        internal static object Cell(object v)
        {
            if (v == null) return "";
            if (v is string) return Cut(((string)v).IndexOf('\0') < 0 ? (string)v : ((string)v).Replace("\0", ""), MostCell);
            if (v is bool) return (bool)v ? "yes" : "no";
            if (v is DateTime) return Iso((DateTime)v);
            if (v is int || v is long || v is decimal || v is double) return Convert.ToDouble(v) < 9e15 && Convert.ToDouble(v) > -9e15 ? v : Convert.ToString(v, CultureInfo.InvariantCulture);
            var d = v as Row;
            if (d != null) return Cut(string.Join("; ", d.Where(p => !Empty(p.Value)).Select(p => p.Key + ": " + Convert.ToString(Cell(p.Value), CultureInfo.InvariantCulture))), MostCell);
            var l = v as IEnumerable;
            if (l != null) return Cut(string.Join(", ", l.Cast<object>().Select(x => Convert.ToString(Cell(x), CultureInfo.InvariantCulture))), MostCell);
            return v.ToString();
        }
        static string Text(object v) { return Convert.ToString(Cell(v), CultureInfo.InvariantCulture); }
        static object Get(Row d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v : null; }
        static string S(Row d, string k) { object v = Get(d, k); return v == null ? "" : Text(v); }

        static bool Time(object v, out DateTime t)
        {
            t = DateTime.MinValue;
            if (v is DateTime) { t = ((DateTime)v).ToUniversalTime(); return true; }
            var s = v as string; if (s == null || s.Length < 16) return false;
            var m = Stamp.Match(s); if (!m.Success) return false;
            Func<int, int> g = i => m.Groups[i].Success ? int.Parse(m.Groups[i].Value) : 0;
            try { t = new DateTime(g(1), g(2), g(3), g(4), g(5), Math.Min(59, g(6)), DateTimeKind.Utc); } catch (ArgumentException) { return false; }
            string z = m.Groups[7].Value.Replace(":", "");
            if (z.Length == 5) t = t.AddMinutes(-(z[0] == '-' ? -1 : 1) * (int.Parse(z.Substring(1, 2)) * 60 + int.Parse(z.Substring(3, 2))));
            return true;
        }

        void Run()
        {
            Directory.CreateDirectory(folder);
            Collection();
            string temp = Path.Combine(folder, "hawk-view-temp");
            line = new Line(temp, end);
            lists = Directory.GetDirectories(root, "EventTimes_*").Length > 0;
            try
            {
                say("Event logs"); Events();
                say("Tables"); Results();
                say("Text logs"); Texts();
                Shortcuts();
                say("Browser history"); Browsers(temp);
                Lists();
                say("Timeline");
                foreach (var t in tables) t.Flush();
                WritePrograms();
                System_();
                var b = new StringBuilder("HAWK_INDEX(");
                Js.Any(b, new Dictionary<string, object> { { "format", 1 }, { "made", Iso(DateTime.UtcNow) }, { "about", about }, { "end", Iso(end) }, { "items", items },
                    { "tables", tables.Where(t => t.Rows > 0).Select(t => t.Info()).ToList() }, { "timeline", line.Finish(folder, days, programDays) }, { "running", programs.Count }, { "notes", notes } });
                File.WriteAllText(Path.Combine(folder, "index.hawk"), b.Append(");").ToString(), new ASCIIEncoding());
            }
            finally { try { Directory.Delete(temp, true); } catch (IOException) { } }
        }

        Row Json(string path)
        {
            try
            {
                var j = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 200 }.DeserializeObject(File.ReadAllText(path, Encoding.UTF8));
                var d = j as Row; if (d != null) return d;
                return j is object[] ? new Row { { "Data", j } } : null;
            }
            catch (Exception e) { if (!(e is ArgumentException || e is InvalidOperationException || e is IOException || e is UnauthorizedAccessException)) throw; notes.Add(Path.GetFileName(path) + " could not be read (" + e.GetType().Name + ")."); return null; }
        }

        void Collection()
        {
            foreach (string p in Directory.GetFiles(root, "Collection_Report_*.json").OrderBy(x => x, StringComparer.Ordinal))
            {
                if (p.EndsWith(".hash.json", StringComparison.OrdinalIgnoreCase)) continue;
                var j = Json(p); var c = Get(j, "ChainOfCustody") as Row; if (c == null) continue;
                host = S(c, "Hostname"); caseNo = S(c, "CaseNumber");
                foreach (var kv in new[] { new[] { "host", host }, new[] { "case", caseNo }, new[] { "by", S(c, "Investigator") }, new[] { "started", S(c, "CollectedAt") }, new[] { "finished", S(j, "FinishedAt") }, new[] { "mode", S(j, "Mode") }, new[] { "tool", S(c, "ToolVersion") }, new[] { "system", "windows" }, new[] { "os", "" } }) about[kv[0]] = kv[1];
                about["admin"] = Get(c, "IsAdmin") is bool && (bool)Get(c, "IsAdmin");
                if (!Time(Get(j, "FinishedAt"), out end)) Time(Get(c, "CollectedAt"), out end);
                items.Clear();
                foreach (Row i in ((Get(j, "Items") as object[]) ?? new object[0]).OfType<Row>())
                    items.Add(new object[] { S(i, "Group"), S(i, "Name"), S(i, "What"), S(i, "Status"), Get(i, "Files") ?? 0, Convert.ToInt64(Get(i, "SizeBytes") ?? 0) / 1024,
                        ((Get(i, "Reasons") as object[]) ?? new object[0]).OfType<Row>().Select(r => new[] { S(r, "Text"), S(r, "Fix") }).ToList() });
            }
            if (about.Count == 0) throw new InvalidOperationException("This is no finished collection: there is no Collection_Report in " + root + ".");
            if (end == DateTime.MinValue) end = DateTime.UtcNow;
        }

        Table New(string name, string path, string file, List<string> cols, int size = TableRows) { var t = new Table(folder, tables.Count + 1, name, path, file, cols, size); tables.Add(t); return t; }

        string ShortName(string file)
        {
            string n = Regex.Replace(Path.GetFileName(file), @"\.(json|tsv|csv|txt|gz|body)\b", "", RegexOptions.None);
            n = Regex.Replace(n, @"_\d{8}[_T]\d{6}Z?$", "");
            foreach (string part in new[] { host, caseNo }) if (part != "") n = Regex.Replace(n, "_" + Regex.Escape(Regex.Replace(part, @"[^\w.\-]", "_")) + "(?=_|$)", "", I);
            return n == "" ? Path.GetFileName(file) : n;
        }

        void Results()
        {
            var all = Directory.GetFiles(root).OrderBy(x => x, StringComparer.Ordinal).ToList();
            foreach (string d in Directory.GetDirectories(root, "Prefetch*").OrderBy(x => x, StringComparer.Ordinal)) all.AddRange(Directory.GetFiles(d).OrderBy(x => x, StringComparer.Ordinal));
            foreach (string p in all)
            {
                string file = Path.GetFileName(p); if (NotShown.IsMatch(file) || new FileInfo(p).Length == 0) continue;
                string shown = p.Substring(root.Length + 1).Replace('\\', '/'), name = ShortName(p);
                if (file.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) { var j = Json(p); if (j != null) Walk(name, "", shown, j, 0); }
                else if (file.EndsWith(".tsv", StringComparison.OrdinalIgnoreCase)) Tabs(name, shown, p, null);
            }
        }

        // Every list of a result becomes a table, single values one table of their own.
        void Walk(string name, string path, string shown, Row d, int depth)
        {
            var single = new List<string[]>();
            foreach (var kv in d)
            {
                if (depth == 0 && Aside.IsMatch(kv.Key) || Empty(kv.Value)) continue;
                string where = path == "" ? kv.Key : path + "." + kv.Key; var l = kv.Value as object[]; var m = kv.Value as Row;
                if (l != null) Rows(name, where, shown, l);
                else if (m != null && depth < 4 && m.Values.Any(x => (x is object[] || x is Row) && !Empty(x))) Walk(name, where, shown, m, depth + 1);
                else if (m != null && depth < 4 && m.Count > 1) { var t = New(name, where, shown, new List<string> { "Name", "Value" }); foreach (var x in m) t.Add(x.Key, Text(x.Value)); }
                else single.Add(new[] { kv.Key, Text(kv.Value) });
            }
            if (single.Count > 0) { var t = New(name, path == "" ? "Summary" : path, shown, new List<string> { "Name", "Value" }); foreach (var s in single) t.Add(s[0], s[1]); }
        }

        void Rows(string name, string path, string shown, object[] v)
        {
            var cols = new List<string>(); var known = new HashSet<string>();
            foreach (var r in v.OfType<Row>()) foreach (string k in r.Keys) if (k != "Hostname" && k != "CollectionTime" && known.Add(k)) cols.Add(k);
            if (cols.Count == 0) { var t0 = New(name, path, shown, new List<string> { "Value" }); foreach (object x in v) t0.Add(Text(x)); return; }
            var t = New(name, path, shown, cols);
            bool copy = NotTimed.IsMatch(name) && (events || !name.EndsWith("_EventLog", StringComparison.Ordinal) && name != "Logon_Sessions") || name == "Program_History" && lists && (path == "FileChanges" || path == "ProgramFiles" || path == "MassRenames");
            var when = copy ? new List<string>() : cols.Where(c => When.IsMatch(c) && !Now.IsMatch(c)).ToList(); var isWhen = new HashSet<string>(when);
            for (int i = 0; i < v.Length; i++)
            {
                var r = v[i] as Row ?? new Row { { cols[0], v[i] } };
                t.Add(cols.Select(c => Get(r, c)).ToArray());
                if (when.Count > 0) Timed(name, path, shown, r, i, when, isWhen);
                if (path == "Data" && name == "Running_Processes") programs.Add(new object[] { Num(r, "PID"), true.Equals(Get(r, "ParentIsStale")) ? 0 : Num(r, "ParentPID"), S(r, "ParentName"), S(r, "ProcessName"), S(r, "ExecutablePath"), S(r, "CommandLine"), S(r, "Owner"), S(r, "StartTime"), S(r, "SHA256").ToLowerInvariant(), S(r, "SignatureStatus"), shown });
                else if (path == "Data" && name == "Network_Connections") sockets.Add(new object[] { Num(r, "PID"), S(r, "LocalAddress"), Num(r, "LocalPort"), S(r, "RemoteAddress"), Num(r, "RemotePort"), S(r, "State") });
            }
        }
        static long Num(Row r, string k) { long n; return long.TryParse(S(r, k), out n) ? n : 0; }

        // Every time in a row of a table becomes a line of the timeline.
        void Timed(string name, string path, string shown, Row r, int i, List<string> when, HashSet<string> isWhen)
        {
            var found = new Dictionary<DateTime, List<string>>();
            foreach (string c in when)
            {
                object v = Get(r, c); var l = v as object[];
                foreach (object x in l ?? new[] { v }) { DateTime t; if (!Time(x, out t) || t.Year < 1990 || t.Year > 2099) continue; t = t.AddTicks(-(t.Ticks % TimeSpan.TicksPerSecond)); List<string> w; if (!found.TryGetValue(t, out w)) found[t] = w = new List<string>(); if (!w.Contains(c)) w.Add(c); }
            }
            if (found.Count == 0) return;
            string rest = string.Join("; ", r.Where(p => !isWhen.Contains(p.Key) && !Empty(p.Value) && !false.Equals(p.Value) && !Regex.IsMatch(p.Key, "^(Hostname|CollectionTime)$|sha|md5", I)).Select(p => p.Key + ": " + Text(p.Value)));
            string user = new[] { "User", "UserName", "Username", "Owner", "Account" }.Select(k => Get(r, k) as string).FirstOrDefault(x => x != null) ?? "";
            foreach (var f in found) line.Add(f.Key, name, path, shown, path + "[" + i + "]", user, string.Join(", ", f.Value) + ". " + rest);
        }

        StreamReader Open(string p) { Stream s = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 16, FileOptions.SequentialScan); return new StreamReader(p.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(s, CompressionMode.Decompress) : s, Encoding.UTF8, true, 1 << 16); }

        void Tabs(string name, string shown, string p, Action<string[], int> also)
        {
            using (var r = Open(p))
            {
                string s = r.ReadLine(); if (s == null) return;
                var t = New(name, "", shown, s.Split('\t').Select(c => c.Trim().TrimStart('#')).Select(c => c == "" ? "Column" : c).ToList());
                for (int i = 0; (s = r.ReadLine()) != null; i++) { var f = s.Split('\t'); t.Add(f); if (also != null) also(f, i); }
            }
        }

        // Copied text logs, line by line: Defender, AnyDesk, TeamViewer, device installation, web server, firewall ...
        static readonly Regex LogName = new Regex(@"(\.(log|txt|trace|old|out|err)|log[._-]?\d*|\.log\.\d+)$", I);
        static readonly Regex InLine = new Regex(@"(?<!\d)(\d{4})[-/.](\d\d)[-/.](\d\d)[T ,]{1,3}(\d\d):(\d\d)(?::(\d\d))?(?:[.,:]\d+)?\s?(Z|[+-]\d\d:?\d\d)?(?![\d:])", RegexOptions.CultureInvariant | RegexOptions.Compiled);
        void Texts()
        {
            foreach (string d in Directory.GetDirectories(root, "RawFiles*"))
                foreach (string p in Find(d, x => LogName.IsMatch(x)))
                {
                    string shown = p.Substring(root.Length + 1).Replace('\\', '/'), label = Path.GetFileNameWithoutExtension(p), user = Owner(Regex.Replace(shown, @"^RawFiles[^/]*/([A-Za-z])/", "$1:/"));
                    try
                    {
                        Encoding e = Encoding.UTF8;
                        using (var s = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        {
                            var h = new byte[4096]; int n = s.Read(h, 0, h.Length), odd = 0, even = 0; if (n < 16) continue;
                            for (int i = 0; i < n; i++) if (h[i] == 0) { if (i % 2 == 1) odd++; else even++; }
                            if (odd > n / 4 && even < n / 40) e = Encoding.Unicode; else if (odd + even > 0) continue;          // UTF-16, often without the mark; or no text at all
                        }
                        using (var r = new StreamReader(p, e, true))
                        {
                            string s; int i = 0;
                            while ((s = r.ReadLine()) != null)
                            {
                                i++; var m = InLine.Match(s.Length > 220 ? s.Substring(0, 220) : s); if (!m.Success) continue;
                                DateTime t; string z = m.Groups[7].Value;
                                if (!Time(m.Groups[1].Value + "-" + m.Groups[2].Value + "-" + m.Groups[3].Value + "T" + m.Groups[4].Value + ":" + m.Groups[5].Value + ":" + (m.Groups[6].Success ? m.Groups[6].Value : "00") + z, out t)) continue;
                                line.Add(t, "log", label, shown, "line " + i, user, s.Trim().Replace('\t', ' ').Replace("\0", ""), z == "");
                            }
                        }
                    }
                    catch (IOException x) { notes.Add(shown + ": not read. " + x.Message.Trim()); }
                    catch (UnauthorizedAccessException x) { notes.Add(shown + ": not read. " + x.Message.Trim()); }
                }
        }

        // Shortcuts, also inside jump lists: which file was opened, and when it was last written.
        static readonly byte[] LinkStart = { 0x4C, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
        static int FindLink(byte[] b, int from)
        {
            for (int i = from; (i = Array.IndexOf(b, (byte)0x4C, i)) >= 0 && i + 76 <= b.Length; i++) { int k = 1; while (k < LinkStart.Length && b[i + k] == LinkStart[k]) k++; if (k == LinkStart.Length) return i; }
            return -1;
        }
        static string[] Link(byte[] b, int at, int end, out DateTime written)
        {
            Func<int, int> u2 = p => { if (p < at || p + 2 > end) throw new IndexOutOfRangeException(); return BitConverter.ToUInt16(b, p); };
            Func<int, int> u4 = p => { if (p < at || p + 4 > end) throw new IndexOutOfRangeException(); return BitConverter.ToInt32(b, p); };
            int flags = u4(at + 20), pos = at + 76; string target = "";
            long w = BitConverter.ToInt64(b, at + 44); written = w > 0 && w < 2650467743990000000L ? DateTime.FromFileTimeUtc(w) : DateTime.MinValue;
            if ((flags & 1) != 0) pos += 2 + u2(pos);
            if ((flags & 2) != 0)
            {
                if ((u4(pos + 8) & 1) != 0) { int s = pos + u4(pos + 16), e = s; if (s < at) throw new IndexOutOfRangeException(); while (e < end && b[e] != 0) e++; target = Encoding.Default.GetString(b, s, e - s); }
                int n = u4(pos); if (n < 0) throw new IndexOutOfRangeException(); pos += n;
            }
            var parts = new string[4];                      // name, relative path, folder, arguments
            for (int i = 0; i < 4; i++)
            {
                if ((flags & (4 << i)) == 0) continue;
                int n = u2(pos), one = (flags & 128) != 0 ? 2 : 1; if (pos + 2 + n * one > end) throw new IndexOutOfRangeException();
                parts[i] = one == 2 ? Encoding.Unicode.GetString(b, pos + 2, n * 2) : Encoding.Default.GetString(b, pos + 2, n); pos += 2 + n * one;
            }
            return new[] { target, parts[0], parts[1], parts[2], parts[3] };
        }
        void Shortcuts()
        {
            Table t = null;
            foreach (string d in Directory.GetDirectories(root, "RawFiles*"))
                foreach (string p in Find(d, x => Regex.IsMatch(x, @"\.lnk(\.evidence)?$|Destinations-ms$", I)))
                {
                    string shown = p.Substring(root.Length + 1).Replace('\\', '/'), user = Owner(Regex.Replace(shown, @"^RawFiles[^/]*/([A-Za-z])/", "$1:/"));
                    try
                    {
                        if (new FileInfo(p).Length > 20 << 20) continue;
                        byte[] b = File.ReadAllBytes(p); bool list = p.EndsWith("-ms", StringComparison.OrdinalIgnoreCase); int n = 0;
                        for (int at = FindLink(b, 0); at >= 0; )
                        {
                            int next = FindLink(b, at + 8); DateTime w; string[] f; n++;
                            try { f = Link(b, at, next > 0 ? next : b.Length, out w); } catch (IndexOutOfRangeException) { at = next; continue; }         // an entry cut into pieces
                            at = next; if (f[0] == "" && f[2] == null && f[4] == null) continue;
                            string name = Path.GetFileName(p), text = name + " opens " + (f[0] != "" ? f[0] : f[2] ?? "(no path)") + (f[4] != null ? "; with: " + f[4] : "") + (f[1] != null ? "; " + f[1] : "");
                            if (t == null) t = New("Shortcuts", "", "RawFiles (shortcuts and jump lists)", new List<string> { "User", "Opens", "With", "TargetWritten", "ShortcutWritten", "Shortcut" });
                            DateTime own = list ? DateTime.MinValue : File.GetLastWriteTimeUtc(p);
                            t.Add(user, f[0] != "" ? f[0] : f[2] ?? "", f[4] ?? "", w.Year > 1990 ? Iso(w) : "", own.Year > 1990 ? Iso(own) : "", shown);
                            if (w.Year > 1990) line.Add(w, "shortcut", "", shown, "target written", user, text);
                            // Windows writes the shortcut in a Recent folder anew each time the file is opened. The copy kept that date.
                            if (own.Year > 1990 && shown.IndexOf("/Recent/", StringComparison.OrdinalIgnoreCase) > 0) line.Add(own, "shortcut", "", shown, "shortcut written", user, "last opened: " + (f[0] != "" ? f[0] : f[2] ?? name));
                        }
                    }
                    catch (IOException x) { notes.Add(shown + ": not read. " + x.Message.Trim()); }
                    catch (UnauthorizedAccessException x) { notes.Add(shown + ": not read. " + x.Message.Trim()); }
                }
        }

        static string Owner(string path) { var m = Home.Match(path); if (!m.Success) return ""; string u = m.Groups[1].Value; switch (u.ToLowerInvariant()) { case "public": case "default": case "default user": case "all users": return ""; } return u; }
        static string SizeText(long n) { foreach (var u in new[] { new { S = "GB", N = 1L << 30 }, new { S = "MB", N = 1L << 20 }, new { S = "KB", N = 1L << 10 } }) if (n >= u.N) { string v = ((double)n / u.N).ToString("0.0", CultureInfo.InvariantCulture); return (v.EndsWith(".0") ? v.Substring(0, v.Length - 2) : v) + " " + u.S; } return n + " bytes"; }

        // The lists with a time for everything: files, changes to files, registry keys.
        void Lists()
        {
            foreach (string d in Directory.GetDirectories(root, "EventTimes_*").OrderBy(x => x, StringComparer.Ordinal))
                foreach (string p in Directory.GetFiles(d).OrderBy(x => x, StringComparer.Ordinal))
                {
                    string shown = p.Substring(root.Length + 1).Replace('\\', '/'), name = Path.GetFileName(p); DateTime near = end.AddDays(-days);
                    if (Regex.IsMatch(name, @"\.body(\.gz)?$")) { say("List of all files"); Files(p, shown); }
                    else if (name.Contains("_changes.tsv")) Tabs(ShortName(p), shown, p, (f, i) => { DateTime t; if (f.Length == 4 && Time(f[0], out t) && t >= near) line.Add(t, "file change", f[1], shown, "line " + (i + 2), Owner(f[2]), f[1] + ": " + f[2] + (f[3] != "" ? ", before: " + f[3] : "")); });
                    else if (name.StartsWith("registry_keys")) Tabs(ShortName(p), shown, p, (f, i) => { DateTime t; if (f.Length == 2 && Time(f[0], out t) && t >= near && !f[1].StartsWith("Amcache")) line.Add(t, "registry key", f[1].Split('\\')[0], shown, "line " + (i + 2), "", "changed: " + f[1]); });
                }
        }

        void Files(string p, string shown)
        {
            var t = New("All_Files", Regex.Replace(ShortName(p), "_files$", ""), shown, new List<string> { "Path", "Type", "Bytes", "Created", "Written", "Details changed", "Read", "Deleted", "Entry" }, FileRows);
            long last = (long)(end - Epoch).TotalSeconds, near = last - days * 86400L, far = last - programDays * 86400L; last += 86400;
            using (var r = Open(p))
            {
                string s;
                while ((s = r.ReadLine()) != null)
                {
                    var f = s.Split('|'); if (f.Length < 11) continue;
                    int o = f.Length - 11; string path = o == 0 ? f[1] : string.Join("|", f, 1, o + 1);
                    long size, read, written, changed, made; long.TryParse(f[6 + o], out size); long.TryParse(f[7 + o], out read); long.TryParse(f[8 + o], out written); long.TryParse(f[9 + o], out changed); long.TryParse(f[10 + o], out made);
                    bool dir = f[3 + o].StartsWith("d"), gone = path.EndsWith(" (deleted)", StringComparison.Ordinal); if (gone) path = path.Substring(0, path.Length - 10);
                    bool second = path.EndsWith(" ($FILE_NAME)", StringComparison.Ordinal); if (second) path = path.Substring(0, path.Length - 13);
                    else t.Add(path, dir ? "folder" : f[3 + o].StartsWith("l") ? "link" : "file", size, made, written, changed, read, gone ? 1 : 0, f[2 + o]);
                    if (written < far && changed < far && made < far) continue;
                    string w1 = "", w2 = ""; long t2 = 0;                 // at most two different times: created and written
                    if (dir || second) { if (near <= made && made <= last) w1 = second ? "created (second date of the file table)" : "created"; }
                    else
                    {
                        if (near <= made && made <= last || far <= made && made <= last && Carrier.IsMatch(path)) w1 = "created";
                        if (near <= written && written <= last) { if (w1 != "" && written == made) w1 = "created, written"; else { w2 = "written"; t2 = written; } }
                        if (w1 == "" && w2 == "" && near <= changed && changed <= last) { w2 = "details changed"; t2 = changed; }
                    }
                    if (w1 != "") Changed(made, w1, path, dir, size, gone, f[2 + o], shown);
                    if (w2 != "") Changed(t2, w2, path, dir, size, gone, f[2 + o], shown);
                }
            }
        }
        void Changed(long t, string what, string path, bool dir, long size, bool gone, string entry, string shown)
        {
            string g = gone ? ", now deleted" : "";
            line.Add(Epoch.AddSeconds(t), "file time", what + g, shown, "entry " + entry, Owner(path), what + ": " + path + (dir ? " (folder)" : " (" + SizeText(size) + ")") + g);
        }

        void Events()
        {
            // A log can also lie among the copied files, under its name on the disk. It counts once. Two logs of one export
            // are never the same, however alike their names are.
            Func<string, string> bare = p => Regex.Replace(Path.GetFileNameWithoutExtension(p).Replace("%4", "/"), "^Microsoft-Windows-", "", I).Replace("/", "-");
            var files = new List<string>(); var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string d in Directory.GetDirectories(root, "EventLogs_Raw*")) files.AddRange(Directory.GetFiles(d, "*.evtx", SearchOption.AllDirectories));
            seen.UnionWith(files.Select(bare));
            foreach (string d in Directory.GetDirectories(root, "RawFiles*")) files.AddRange(Find(d, p => p.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase) && !seen.Contains(bare(p))));
            files = files.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
            events = files.Any(p => Path.GetFileName(p).StartsWith("Security", StringComparison.OrdinalIgnoreCase));
            // The largest first, so the threads end together. Half of the processors: the computer may still be in use.
            Parallel.ForEach(files.OrderByDescending(p => new FileInfo(p).Length), new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(6, Environment.ProcessorCount / 2)) }, p =>
            {
                string shown = p.Substring(root.Length + 1).Replace('\\', '/'); int bad = 0;
                try
                {
                    using (var reader = new EventLogReader(new EventLogQuery(p, PathType.FilePath)))
                        while (true)
                        {
                            string xml;
                            try { using (var rec = reader.ReadEvent()) { if (rec == null) break; xml = rec.ToXml(); } }
                            catch (EventLogException) { if (++bad > 1000) break; continue; }
                            try { One(xml, shown); } catch (XmlException) { bad++; }
                        }
                }
                catch (Exception e) { if (!(e is EventLogException || e is UnauthorizedAccessException || e is IOException)) throw; lock (notes) notes.Add(shown + ": not read. " + e.Message.Trim()); }
                if (bad > 0) lock (notes) notes.Add(shown + ": read in part. " + bad + " damaged records were left out.");
            });
            notes.Sort(StringComparer.Ordinal);
        }

        void One(string xml, string shown)
        {
            var f = new Dictionary<string, string>(); var order = new List<string>(); string time = ""; int loose = 0;
            using (var r = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { CheckCharacters = false, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                bool system = false, data = false; string name = null, attr = null;
                while (r.Read())
                {
                    if (r.NodeType == XmlNodeType.Element)
                    {
                        if (r.Depth == 1) { system = r.LocalName == "System"; data = !system && r.LocalName != "RenderingInfo"; }
                        if (system && r.LocalName == "TimeCreated") time = r.GetAttribute("SystemTime") ?? "";
                        name = r.LocalName; attr = data ? r.GetAttribute("Name") : null; if (r.IsEmptyElement) name = null;
                    }
                    else if ((r.NodeType == XmlNodeType.Text || r.NodeType == XmlNodeType.CDATA) && name != null && (system || data))
                    {
                        string k = attr ?? (data && name == "Data" ? "Data" + (loose++ > 0 ? " " + loose : "") : name);
                        if (!f.ContainsKey(k)) { f[k] = r.Value; if (data) order.Add(k); }
                    }
                }
            }
            DateTime t; if (!Time(time, out t)) return;
            string v, label = (f.TryGetValue("Channel", out v) && v != "" ? v : "Windows") + " event " + (f.TryGetValue("EventID", out v) ? v : ""), id = f.TryGetValue("EventRecordID", out v) ? v : "";
            var b = new StringBuilder(label).Append(": "); bool first = true;
            foreach (string k in order)
            {
                v = f[k].Trim(); if (v == "" || v == "-" || v.StartsWith("%%", StringComparison.Ordinal) || LeaveOut.Contains(k)) continue;
                if (!first) b.Append("; "); first = false; b.Append(k).Append(": ").Append(v.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ')); if (b.Length > 1000) break;
            }
            string user = UserKeys.Select(k => { string x; return f.TryGetValue(k, out x) && x != "" && x != "-" && x.Length < 120 ? x : null; }).FirstOrDefault(x => x != null) ?? "";
            line.Add(t, "event", label, shown, id, user, b.ToString());
        }

        // Files below a folder. Links are not followed and folders that cannot be opened are passed over.
        static IEnumerable<string> Find(string top, Func<string, bool> want)
        {
            var todo = new Stack<string>(); todo.Push(top);
            while (todo.Count > 0)
            {
                string d = todo.Pop(); string[] files, dirs;
                try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); } catch (IOException) { continue; } catch (UnauthorizedAccessException) { continue; }
                foreach (string x in dirs) if ((File.GetAttributes(x) & FileAttributes.ReparsePoint) == 0) todo.Push(x);
                foreach (string x in files) if (want(x)) yield return x;
            }
        }

        void Browsers(string temp)
        {
            var found = new List<string>(); var seen = new HashSet<string>();
            foreach (string d in Directory.GetDirectories(root).Where(x => Regex.IsMatch(Path.GetFileName(x), "^(RawFiles|Browser)", I)))
                found.AddRange(Find(d, p => Regex.IsMatch(Path.GetFileName(p), @"^(.*[_\-])?(History|places\.sqlite)(\.db)?$", I)));
            if (found.Count == 0) return;
            if (!Lite.Here) { notes.Add(found.Count + " browser histories were not read: this Windows has no database library for them. Build this page again on a newer Windows or with Python."); return; }
            string copy = Path.Combine(temp, "h.db");
            foreach (string p in found.OrderBy(x => x, StringComparer.Ordinal))
            {
                string shown = p.Substring(root.Length + 1).Replace('\\', '/'), user = ""; var m = Regex.Match(shown, @"/Users/([^/]+)/", I); if (m.Success) user = m.Groups[1].Value;
                try
                {
                    foreach (string e in new[] { "", "-wal", "-shm", "-journal" }) File.Delete(copy + e);
                    File.Copy(p, copy); File.SetAttributes(copy, FileAttributes.Normal); if (File.Exists(p + "-wal")) { File.Copy(p + "-wal", copy + "-wal"); File.SetAttributes(copy + "-wal", FileAttributes.Normal); }
                    if (!seen.Add(new FileInfo(copy).Length + "|" + user + "|" + shown.Substring(shown.IndexOf("/Users/", StringComparison.OrdinalIgnoreCase) + 1))) continue;
                    var chrome = Lite.Read(copy, "SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time", 3);
                    if (chrome != null)
                    {
                        Pages(chrome, shown, user, 11644473600L);
                        int n = 0; foreach (var r in Lite.Read(copy, "SELECT start_time, target_path, tab_url, total_bytes FROM downloads ORDER BY start_time", 4) ?? new List<string[]>()) { n++; long v; if (long.TryParse(r[0], out v) && v > 0) line.Add(Epoch.AddSeconds(v / 1000000 - 11644473600L), "download", "", shown, "download " + n, user, r[1] + "; from: " + r[2] + "; " + r[3] + " bytes"); }
                        continue;
                    }
                    var fox = Lite.Read(copy, "SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date", 3);
                    if (fox == null) continue;
                    Pages(fox, shown, user, 0);
                    int k = 0; foreach (var r in Lite.Read(copy, "SELECT a.dateAdded, a.content, p.url FROM moz_annos a JOIN moz_places p ON p.id = a.place_id WHERE a.content LIKE 'file:%'", 3) ?? new List<string[]>()) { k++; long v; if (long.TryParse(r[0], out v) && v > 0) line.Add(Epoch.AddSeconds(v / 1000000), "download", "", shown, "download " + k, user, r[1] + "; from: " + r[2]); }
                }
                catch (IOException e) { notes.Add(shown + ": not read. " + e.Message.Trim()); }
                catch (UnauthorizedAccessException e) { notes.Add(shown + ": not read. " + e.Message.Trim()); }
            }
        }
        void Pages(List<string[]> rows, string shown, string user, long back)
        {
            int n = 0; if (rows.Count == 0) return;
            var t = New("Browser_Artifacts", "Pages." + (user == "" ? "" : user + ".") + (tables.Count + 1), shown, new List<string> { "Time", "Address", "Title" });
            foreach (var r in rows) { n++; long v; if (!long.TryParse(r[0], out v) || v <= 0) continue; DateTime at = Epoch.AddSeconds(v / 1000000 - back); t.Add(Iso(at), r[1], r[2]); line.Add(at, "web page", "", shown, "visit " + n, user, r[1] + "; title: " + r[2]); }
        }

        void WritePrograms()
        {
            var b = new StringBuilder(); Js.Any(b, new Dictionary<string, object> { { "programs", programs }, { "sockets", sockets } });
            Pack(folder, "p", b.ToString());
        }

        void System_()
        {
            foreach (string p in Directory.GetFiles(root, "System_Info_*.json"))
            {
                if (p.EndsWith(".hash.json", StringComparison.OrdinalIgnoreCase)) continue;
                var j = Json(p); var s = Get(j, "System") as Row; DateTime t;
                about["os"] = (S(s, "OSCaption") + " " + S(s, "OSVersion")).Trim(); about["zone"] = S(Get(j, "ChainOfCustody") as Row, "TimeZone"); about["boot"] = Time(Get(s, "LastBootTime"), out t) ? Iso(t) : "";
            }
        }
    }
}
