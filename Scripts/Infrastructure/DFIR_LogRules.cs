// Community (Sigma) rules on Windows event logs, for machines without Python.
// The rules come from Tools\hawk_rules.json.gz. Tools\hawk_logs.py is the same engine in Python; test\Test-LogRules.ps1 checks
// that both give the same matches. Nothing in a log is ever run. C# 5, as Windows PowerShell 5.1 compiles it.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Xml;

namespace HawkLogs
{
    public class Rule
    {
        public string Id, Title, Level, Author, FalsePositives;
        public string[] Techniques;
        public int[] Code;                       // a leaf number, or -1 and, -2 or, -3 not
    }

    public class Example { public string Time, Log, Detail; }

    public class Hit
    {
        public Rule Rule; public string Computer, First, Last; public int Count;
        public List<Example> Examples = new List<Example>();
    }

    delegate bool Test(string v, string low, Dictionary<string, string> f);

    class Leaf { public string Field; public Test Run; }

    class Place { public HashSet<string> Ids; public Rule Rule; }

    public class RuleSet
    {
        public string Source, License, Commit, Date;
        public int Count;
        internal List<Leaf> Leaves = new List<Leaf>();
        Dictionary<string, List<Place>> index = new Dictionary<string, List<Place>>(StringComparer.OrdinalIgnoreCase);
        static readonly TimeSpan Limit = TimeSpan.FromSeconds(1);

        public RuleSet(string path, string least)
        {
            string text;
            using (var fs = File.OpenRead(path)) using (var gz = new GZipStream(fs, CompressionMode.Decompress)) using (var r = new StreamReader(gz, Encoding.UTF8)) text = r.ReadToEnd();
            var doc = (Dictionary<string, object>)new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 50 }.DeserializeObject(text);
            Source = "" + doc["source"]; License = "" + doc["license"]; Commit = "" + doc["commit"]; Date = "" + doc["date"];
            var levels = new List<string> { "informational", "low", "medium", "high", "critical" };
            var known = new Dictionary<string, int>();
            foreach (Dictionary<string, object> r in (object[])doc["rules"])
            {
                if (levels.IndexOf("" + r["l"]) < levels.IndexOf(least)) continue;
                var places = ((object[])r["w"]).Cast<object[]>().Where(w => !("" + w[0]).StartsWith("linux:")).ToArray();
                if (places.Length == 0) continue;
                var rule = new Rule { Id = "" + r["id"], Title = "" + r["t"], Level = "" + r["l"], Author = "" + r["a"], FalsePositives = "" + r["f"],
                                      Techniques = ((object[])r["k"]).Select(k => "" + k).ToArray() };
                var code = new List<int>();
                foreach (var c in (object[])r["c"])
                {
                    var s = c as string;
                    if (s != null) { code.Add(s == "&" ? -1 : s == "|" ? -2 : -3); continue; }
                    var leaf = (object[])c;
                    var tests = ((object[])leaf[2]).Cast<object[]>().Select(t => new[] { "" + t[0], "" + t[1] }).ToArray();
                    string key = leaf[0] + "\u0001" + leaf[1] + "\u0001" + string.Join("\u0001", tests.Select(t => t[0] + "\u0002" + t[1]));
                    int n;
                    if (!known.TryGetValue(key, out n)) { n = Leaves.Count; known[key] = n; Leaves.Add(new Leaf { Field = "" + leaf[1], Run = Make("" + leaf[0], tests) }); }
                    code.Add(n);
                }
                rule.Code = code.ToArray();
                Count++;
                foreach (var w in places)
                {
                    List<Place> list;
                    if (!index.TryGetValue("" + w[0], out list)) index["" + w[0]] = list = new List<Place>();
                    list.Add(new Place { Ids = new HashSet<string>(((object[])w[1]).Select(i => "" + i)), Rule = rule });
                }
            }
        }

        internal Rule[] For(string channel, string id)
        {
            List<Place> list;
            if (!index.TryGetValue(channel, out list)) return new Rule[0];
            return list.Where(p => p.Ids.Count == 0 || p.Ids.Contains(id)).Select(p => p.Rule).ToArray();
        }

        public bool Knows(string channel) { return index.ContainsKey(channel); }

        static Test Make(string how, string[][] tests)
        {
            if (how == "n") return (v, s, f) => v == null;
            if (how == "x") return (v, s, f) => v != null;
            Test[] checks = how == "&" || how == "R" ? tests.Select(t => Check(t[0], new[] { t[1] })).ToArray()
                                                     : tests.GroupBy(t => t[0]).Select(g => Check(g.Key, g.Select(t => t[1]).ToArray())).ToArray();
            if (checks.Length == 1) return checks[0];
            if (how == "&" || how == "R") return (v, s, f) => { foreach (var c in checks) if (!c(v, s, f)) return false; return true; };
            return (v, s, f) => { foreach (var c in checks) if (c(v, s, f)) return true; return false; };
        }

        static bool Any(string[] all, Func<string, bool> hit) { foreach (var t in all) if (hit(t)) return true; return false; }

        static Test Check(string op, string[] texts)
        {
            var low = texts.Select(t => t.ToLowerInvariant()).ToArray();
            const StringComparison O = StringComparison.Ordinal;
            switch (op)
            {
                case "q": var only = new HashSet<string>(low); return (v, s, f) => v != null && (only.Contains(s) || only.Contains(s.Trim()));
                case "c": return (v, s, f) => v != null && Any(low, t => s.IndexOf(t, O) >= 0);
                case "s": return (v, s, f) => v != null && Any(low, t => s.StartsWith(t, O));
                case "e": return (v, s, f) => v != null && Any(low, t => s.EndsWith(t, O) || s.TrimEnd().EndsWith(t, O));
                case "Q": return (v, s, f) => v != null && Any(texts, t => v == t);
                case "C": return (v, s, f) => v != null && Any(texts, t => v.IndexOf(t, O) >= 0);
                case "S": return (v, s, f) => v != null && Any(texts, t => v.StartsWith(t, O));
                case "E": return (v, s, f) => v != null && Any(texts, t => v.EndsWith(t, O));
                case "a": return (v, s, f) => v != null;
                case "n": return (v, s, f) => v == null;
                case "f": return (v, s, f) => v != null && Any(texts, t => { string o; return s == (f.TryGetValue(t, out o) ? o : "").ToLowerInvariant(); });
                case "r":
                case "p":
                    // '$' in Python and .NET both match before a last line feed, so the patterns mean the same.
                    var opt = RegexOptions.Singleline | RegexOptions.CultureInvariant | (op == "r" ? RegexOptions.IgnoreCase : RegexOptions.None);
                    var pats = texts.Select(t => new Regex(t, opt, Limit)).ToArray();
                    return (v, s, f) =>
                    {
                        if (v == null) return false;
                        if (v.Length > 20000) v = v.Substring(0, 20000);
                        foreach (var p in pats) try { if (p.IsMatch(v)) return true; } catch (RegexMatchTimeoutException) { }
                        return false;
                    };
                case "d":
                    var nets = texts.Select(t => t.Split('/')).Select(p => new { A = IPAddress.Parse(p[0]).GetAddressBytes(), N = int.Parse(p[1]) }).ToArray();
                    return (v, s, f) =>
                    {
                        IPAddress a;
                        if (v == null || !IPAddress.TryParse(v, out a)) return false;
                        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
                        var b = a.GetAddressBytes();
                        foreach (var n in nets)
                        {
                            if (n.A.Length != b.Length) continue;
                            bool same = true;
                            for (int i = 0; i < n.N && same; i++) same = ((n.A[i / 8] ^ b[i / 8]) & (0x80 >> (i % 8))) == 0;
                            if (same) return true;
                        }
                        return false;
                    };
                default:
                    long limit = long.Parse(texts[0]);
                    return (v, s, f) =>
                    {
                        long n;
                        if (v == null) return false;
                        if (!(v.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? long.TryParse(v.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out n) : long.TryParse(v, out n))) return false;
                        return op == ">" ? n > limit : op == "]" ? n >= limit : op == "<" ? n < limit : n <= limit;
                    };
            }
        }
    }

    public class Hunt
    {
        readonly RuleSet rules;
        readonly string own;
        readonly object gate = new object();
        public List<string> Files = new List<string>(), Problems = new List<string>();
        public Dictionary<string, long> Events = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);     // PC1 and pc1 are one computer
        public string FirstEvent = "", LastEvent = "";
        public int OwnBlocks;
        Dictionary<string, Hit> hits = new Dictionary<string, Hit>(StringComparer.OrdinalIgnoreCase);

        // ownText: the source of this toolkit. Script blocks that are word for word part of it are not reported.
        public Hunt(RuleSet rules, string ownText) { this.rules = rules; own = ownText ?? ""; }

        public IEnumerable<Hit> Hits { get { return hits.Values; } }

        public void Run(string[] paths, int threads)
        {
            // Each file is read on its own and added in the order of the names, so the same logs always give the same result.
            paths = paths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
            var add = new Action[paths.Length];
            Parallel.For(0, paths.Length, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, threads) }, i =>
            {
                string p = paths[i];
                try { add[i] = One(p); lock (gate) Files.Add(p); }
                catch (Exception e) { lock (gate) Problems.Add(Path.GetFileName(p) + ": " + e.Message.Trim()); }
            });
            foreach (var a in add) if (a != null) a();
            Problems.Sort(StringComparer.Ordinal);
        }

        // Events as text, for tests.
        public void RunXml(string name, string[] events)
        {
            int i = 0;
            Count(name, () => i < events.Length ? events[i++] : null, 0)();
            Files.Add(name);
        }

        Action One(string path)
        {
            int bad = 0;
            using (var reader = new EventLogReader(new EventLogQuery(path, PathType.FilePath)))
                return Count(path, () =>
                {
                    while (true)
                    {
                        try { using (var rec = reader.ReadEvent()) return rec == null ? null : rec.ToXml(); }
                        catch (EventLogException) { if (++bad > 1000) return null; }
                    }
                }, 0, () => bad);
        }

        Action Count(string path, Func<string> next, int bad, Func<int> alsoBad = null)
        {
            var cache = new Dictionary<string, Rule[]>();
            var mine = new Dictionary<string, Hit>(StringComparer.OrdinalIgnoreCase);
            var count = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            string first = "", last = "";
            int ownBlocks = 0;
            string xml;
            while ((xml = next()) != null)
            {
                Dictionary<string, string> f;
                try { f = Fields(xml); }
                catch (XmlException) { bad++; continue; }
                string host = Get(f, "Computer"), when = Get(f, "_time"), id = Get(f, "EventID"), channel = Get(f, "Channel");
                long c; count.TryGetValue(host, out c); count[host] = c + 1;
                if (when != "")
                {
                    if (first == "" || string.CompareOrdinal(when, first) < 0) first = when;
                    if (string.CompareOrdinal(when, last) > 0) last = when;
                }
                Rule[] some; string key = channel + "\n" + id;
                if (!cache.TryGetValue(key, out some)) cache[key] = some = rules.For(channel, id);
                if (some.Length == 0) continue;
                if (id == "4104" && own != "")
                {
                    string t = Get(f, "ScriptBlockText").Replace("\r", "").Trim();
                    if (t.Length >= 200 && own.IndexOf(t, StringComparison.Ordinal) >= 0) { ownBlocks++; continue; }
                }
                Rename(f, channel, id);
                foreach (var r in Match(some, f)) Add(mine, r, f, host, when, channel, id);
            }
            if (alsoBad != null) bad += alsoBad();
            return () =>
            {
                foreach (var h in mine) Merge(h.Key, h.Value);
                foreach (var c in count) { long o; Events.TryGetValue(c.Key, out o); Events[c.Key] = o + c.Value; }
                if (first != "" && (FirstEvent == "" || string.CompareOrdinal(first, FirstEvent) < 0)) FirstEvent = first;
                if (string.CompareOrdinal(last, LastEvent) > 0) LastEvent = last;
                if (bad > 0) Problems.Add(Path.GetFileName(path) + ": " + bad + " damaged records");
                OwnBlocks += ownBlocks;
            };
        }

        List<Rule> Match(Rule[] some, Dictionary<string, string> f)
        {
            var found = new List<Rule>();
            var done = new Dictionary<int, bool>();
            var low = new Dictionary<string, string>();
            var stack = new bool[64];
            string every = null;
            foreach (var r in some)
            {
                int n = 0;
                foreach (int c in r.Code)
                {
                    if (c == -3) { stack[n - 1] = !stack[n - 1]; continue; }
                    if (c < 0) { n--; stack[n - 1] = c == -1 ? stack[n - 1] && stack[n] : stack[n - 1] || stack[n]; continue; }
                    bool hit;
                    if (!done.TryGetValue(c, out hit))
                    {
                        var leaf = rules.Leaves[c];
                        string v, s = null;
                        if (leaf.Field == "") { if (every == null) every = string.Join("\n", f.Where(p => p.Key[0] != '_').Select(p => p.Value)); v = every; }
                        else f.TryGetValue(leaf.Field, out v);
                        if (v != null && !low.TryGetValue(leaf.Field, out s)) low[leaf.Field] = s = v.ToLowerInvariant();
                        done[c] = hit = leaf.Run(v, s, f);
                    }
                    if (n == stack.Length) Array.Resize(ref stack, n * 2);
                    stack[n++] = hit;
                }
                if (stack[0]) found.Add(r);
            }
            return found;
        }

        static string Get(Dictionary<string, string> f, string k) { string v; return f.TryGetValue(k, out v) ? v : ""; }

        static Dictionary<string, string> Fields(string xml)
        {
            var f = new Dictionary<string, string>();
            var seen = new HashSet<string>();
            var loose = new List<string>();
            var doc = new XmlDocument { XmlResolver = null };
            using (var r = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { CheckCharacters = false, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })) doc.Load(r);
            foreach (XmlNode part in doc.DocumentElement.ChildNodes)
            {
                if (part.LocalName == "System")
                {
                    foreach (XmlNode n in part.ChildNodes)
                    {
                        if (n.LocalName == "Provider") f["Provider_Name"] = At(n, "Name");
                        else if (n.LocalName == "TimeCreated") f["_time"] = At(n, "SystemTime");
                        else if (n.LocalName == "Security") f["UserID"] = At(n, "UserID");
                        else if (n.LocalName != "Execution" && n.LocalName != "Correlation") f[n.LocalName] = n.InnerText;
                    }
                }
                else if (part.LocalName != "RenderingInfo") Walk(part, part, f, seen, loose);
            }
            if (loose.Count > 0) f["Data"] = string.Join(", ", loose);
            return f;
        }

        static string At(XmlNode n, string name) { var a = n.Attributes[name]; return a == null ? "" : a.Value; }

        static void Walk(XmlNode n, XmlNode top, Dictionary<string, string> f, HashSet<string> seen, List<string> loose)
        {
            bool kids = false;
            foreach (XmlNode k in n.ChildNodes) if (k.NodeType == XmlNodeType.Element) { kids = true; Walk(k, top, f, seen, loose); }
            if (kids || n == top) return;
            string name = n.Attributes["Name"] == null ? null : n.Attributes["Name"].Value;
            if (n.LocalName == "Data" && name == null) { loose.Add(n.InnerText); return; }
            if (string.IsNullOrEmpty(name)) name = n.LocalName;
            if (name == "EventID" || name == "Channel" || name == "Computer" || name == "Provider_Name" || !seen.Add(name)) return;
            f[name] = n.InnerText;
        }

        static void Rename(Dictionary<string, string> f, string channel, string id)
        {
            foreach (var k in new[] { "New Value", "Old Value" }) if (f.ContainsKey(k)) f[k.Replace(" ", "")] = f[k];      // Defender log
            if (channel != "Security") return;
            if (id == "4688")
            {
                string pid = Get(f, "ProcessId");
                f["Image"] = Get(f, "NewProcessName");
                if (f.ContainsKey("ParentProcessName")) f["ParentImage"] = f["ParentProcessName"];
                if (f.ContainsKey("NewProcessId")) f["ProcessId"] = f["NewProcessId"];
                f["ParentProcessId"] = pid;
                if (f.ContainsKey("SubjectLogonId")) f["LogonId"] = f["SubjectLogonId"];
                f["User"] = Get(f, "SubjectDomainName") + "\\" + Get(f, "SubjectUserName");
                string l = Get(f, "MandatoryLabel");
                f["IntegrityLevel"] = l == "S-1-16-4096" ? "Low" : l == "S-1-16-8192" ? "Medium" : l == "S-1-16-12288" ? "High" : l == "S-1-16-16384" ? "System" : l;
            }
            else if (id == "4657")
            {
                string k = Regex.Replace(Get(f, "ObjectName"), @"^\\REGISTRY\\MACHINE", "HKLM", RegexOptions.IgnoreCase);
                f["TargetObject"] = Regex.Replace(k, @"^\\REGISTRY\\USER", "HKU", RegexOptions.IgnoreCase) + "\\" + Get(f, "ObjectValueName");
                f["Details"] = Get(f, "NewValue"); f["EventType"] = "SetValue"; f["Image"] = Get(f, "ProcessName");
            }
            else if (id == "5156")
            {
                f["Image"] = Get(f, "Application"); f["DestinationIp"] = Get(f, "DestAddress"); f["DestinationPort"] = Get(f, "DestPort");
                f["SourceIp"] = Get(f, "SourceAddress"); f["Initiated"] = Get(f, "Direction") == "%%14593" ? "true" : "false";
            }
        }

        static readonly string[] Show = { "CommandLine", "Image", "ParentImage", "User", "TargetObject", "Details", "TargetFilename", "ImageLoaded", "PipeName",
            "DestinationIp", "DestinationHostname", "QueryName", "ServiceName", "ImagePath", "TaskName", "TargetUserName", "SubjectUserName", "IpAddress",
            "WorkstationName", "ScriptBlockText", "TargetImage", "ShareName", "RelativeTargetName", "Threat Name", "Path", "Data" };

        static string Describe(Dictionary<string, string> f)
        {
            var bits = new List<string>(); int left = 700;
            foreach (var k in Show)
            {
                string v = Get(f, k);
                if (v == "" || v == "-" || left <= 0) continue;
                v = Regex.Replace(v, @"\s+", " ");
                if (v.Length > Math.Min(300, left)) v = v.Substring(0, Math.Min(300, left));
                bits.Add(k + ": " + v); left -= v.Length;
            }
            return string.Join("; ", bits);
        }

        static void Add(Dictionary<string, Hit> to, Rule r, Dictionary<string, string> f, string host, string when, string channel, string id)
        {
            Hit h; string key = host + "\n" + r.Id;
            if (!to.TryGetValue(key, out h)) to[key] = h = new Hit { Rule = r, Computer = host, First = when, Last = when };
            h.Count++;
            if (when != "" && (h.First == "" || string.CompareOrdinal(when, h.First) < 0)) h.First = when;
            if (string.CompareOrdinal(when, h.Last) > 0) h.Last = when;
            if (h.Examples.Count >= 5) return;
            string text = Describe(f);
            if (h.Examples.Any(e => e.Detail == text)) return;
            h.Examples.Add(new Example { Time = when, Log = channel + ", event " + id + ", record " + Get(f, "EventRecordID"), Detail = text });
        }

        void Merge(string key, Hit h)
        {
            Hit o;
            if (!hits.TryGetValue(key, out o)) { hits[key] = h; return; }
            o.Count += h.Count;
            if (o.First == "" || h.First != "" && string.CompareOrdinal(h.First, o.First) < 0) o.First = h.First;
            if (string.CompareOrdinal(h.Last, o.Last) > 0) o.Last = h.Last;
            foreach (var e in h.Examples) if (o.Examples.Count < 5 && !o.Examples.Any(x => x.Detail == e.Detail)) o.Examples.Add(e);
        }
    }
}
