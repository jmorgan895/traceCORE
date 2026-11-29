// traceCORE 7.4 - timeline helpers, compiled on first use (or loaded from the signed TcTimeline.dll of a release build).
//   TraceCore.Hive          read-only Windows registry hive reader (REGF): Amcache.hve and (7.5) SYSTEM, SOFTWARE and
//                           NTUSER.DAT copies on the drive. Transaction logs are not applied (see Dirty).
//   TraceCore.TimelineIndex builds a time-sorted index of a matter's records.csv and answers filtered, paged queries.
// C# 5 only (Windows PowerShell 5.1 compiles with the .NET Framework compiler). Reads files; never writes outside the
// index folder it is given.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace TraceCore
{
    public class HiveKey
    {
        internal Hive H; internal int Off;
        public string Name; public DateTime LastWriteUtc;
        public HiveKey[] SubKeys() { return H.SubKeysOf(this); }
        public HiveKey Sub(string name) { foreach (HiveKey k in SubKeys()) { if (string.Equals(k.Name, name, StringComparison.OrdinalIgnoreCase)) return k; } return null; }
        public Dictionary<string, object> Values() { return H.ValuesOf(this); }
    }

    public class Hive
    {
        byte[] b;
        public HiveKey Root;
        public Hive(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            { b = new byte[fs.Length]; int got = 0; while (got < b.Length) { int n = fs.Read(b, got, b.Length - got); if (n <= 0) break; got += n; } }
            if (b.Length < 0x1020 || b[0] != (byte)'r' || b[1] != (byte)'e' || b[2] != (byte)'g' || b[3] != (byte)'f') throw new InvalidDataException("Not a registry hive (no regf signature).");
            Root = Key(BitConverter.ToInt32(b, 0x24));
        }
        // 7.5: path lookup ("ControlSet001\Enum\USBSTOR") and whether the hive was closed cleanly. A hive whose two
        // sequence numbers differ has changes still in its .LOG1/.LOG2 transaction logs; they are not applied here.
        public HiveKey Open(string path)
        {
            HiveKey k = Root; if (string.IsNullOrEmpty(path)) return k;
            foreach (string part in path.Split('\\')) { if (part.Length == 0) continue; k = k.Sub(part); if (k == null) return null; }
            return k;
        }
        public bool Dirty { get { return BitConverter.ToUInt32(b, 4) != BitConverter.ToUInt32(b, 8); } }
        int Cell(int rel) { int a = 0x1000 + rel; if (rel < 0 || a + 4 > b.Length) throw new InvalidDataException("Cell outside the hive."); return a + 4; }
        HiveKey Key(int rel)
        {
            int p = Cell(rel);
            if (b[p] != (byte)'n' || b[p + 1] != (byte)'k') throw new InvalidDataException("Expected a key record.");
            int flags = BitConverter.ToUInt16(b, p + 2);
            HiveKey k = new HiveKey(); k.H = this; k.Off = rel;
            k.LastWriteUtc = DateTime.FromFileTimeUtc(BitConverter.ToInt64(b, p + 4));
            int nl = BitConverter.ToUInt16(b, p + 0x48);
            k.Name = (flags & 0x20) != 0 ? Encoding.GetEncoding(28591).GetString(b, p + 0x4C, nl) : Encoding.Unicode.GetString(b, p + 0x4C, nl);
            return k;
        }
        internal HiveKey[] SubKeysOf(HiveKey k)
        {
            int p = Cell(k.Off); List<HiveKey> o = new List<HiveKey>();
            int count = BitConverter.ToInt32(b, p + 0x14); int list = BitConverter.ToInt32(b, p + 0x1C);
            if (count > 0 && list != -1) AddList(list, o, 0);
            return o.ToArray();
        }
        void AddList(int rel, List<HiveKey> o, int depth)
        {
            if (depth > 4) return;
            int p = Cell(rel); string sig = Encoding.ASCII.GetString(b, p, 2); int n = BitConverter.ToUInt16(b, p + 2);
            if (sig == "lf" || sig == "lh") { for (int i = 0; i < n; i++) o.Add(Key(BitConverter.ToInt32(b, p + 4 + i * 8))); }
            else if (sig == "li") { for (int i = 0; i < n; i++) o.Add(Key(BitConverter.ToInt32(b, p + 4 + i * 4))); }
            else if (sig == "ri") { for (int i = 0; i < n; i++) AddList(BitConverter.ToInt32(b, p + 4 + i * 4), o, depth + 1); }
        }
        internal Dictionary<string, object> ValuesOf(HiveKey k)
        {
            Dictionary<string, object> o = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            int p = Cell(k.Off); int count = BitConverter.ToInt32(b, p + 0x24); int list = BitConverter.ToInt32(b, p + 0x28);
            if (count <= 0 || list == -1) return o;
            int lp = Cell(list);
            for (int i = 0; i < count; i++)
            {
                try
                {
                    int vp = Cell(BitConverter.ToInt32(b, lp + i * 4));
                    if (b[vp] != (byte)'v' || b[vp + 1] != (byte)'k') continue;
                    int nl = BitConverter.ToUInt16(b, vp + 2); uint size = BitConverter.ToUInt32(b, vp + 4); int doff = BitConverter.ToInt32(b, vp + 8);
                    int type = BitConverter.ToInt32(b, vp + 0xC); int fl = BitConverter.ToUInt16(b, vp + 0x10);
                    string name = nl == 0 ? "(default)" : ((fl & 1) != 0 ? Encoding.GetEncoding(28591).GetString(b, vp + 0x14, nl) : Encoding.Unicode.GetString(b, vp + 0x14, nl));
                    byte[] d; bool inline = (size & 0x80000000) != 0; int len = (int)(size & 0x7FFFFFFF);
                    if (inline) { d = new byte[Math.Min(len, 4)]; Array.Copy(BitConverter.GetBytes(doff), d, d.Length); }
                    else if (len > 16344) { continue; } // big-data cells are not needed for Amcache
                    else { int dp = Cell(doff); d = new byte[len]; Array.Copy(b, dp, d, 0, len); }
                    object v;
                    if (type == 1 || type == 2) v = Encoding.Unicode.GetString(d).TrimEnd('\0');
                    else if (type == 4 && d.Length >= 4) v = BitConverter.ToUInt32(d, 0);
                    else if (type == 11 && d.Length >= 8) v = BitConverter.ToUInt64(d, 0);
                    else if (type == 7) v = Encoding.Unicode.GetString(d).TrimEnd('\0').Split('\0');
                    else v = d;
                    o[name] = v;
                }
                catch (Exception) { }
            }
            return o;
        }

        static string S(Dictionary<string, object> v, string n) { object x; if (v.TryGetValue(n, out x) && x != null) { return x is byte[] ? BitConverter.ToString((byte[])x) : Convert.ToString(x, CultureInfo.InvariantCulture); } return ""; }
        // Windows 10/11 Amcache: Root\InventoryApplicationFile\<entry>. One row per program file Windows has seen.
        // Columns: Entry, KeyLastWriteUtc, Path, Sha1, Publisher, Product, Version, LinkDate, Name, Size, ProgramId
        public static List<string[]> AmcacheFiles(string path)
        {
            Hive h = new Hive(path); List<string[]> o = new List<string[]>();
            HiveKey root = h.Root.Sub("Root"); if (root == null) root = h.Root;
            HiveKey inv = root.Sub("InventoryApplicationFile"); if (inv == null) return o;
            foreach (HiveKey e in inv.SubKeys())
            {
                Dictionary<string, object> v = e.Values();
                string sha = S(v, "FileId"); if (sha.Length == 44 && sha.StartsWith("0000")) sha = sha.Substring(4);
                o.Add(new string[] { e.Name, e.LastWriteUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), S(v, "LowerCaseLongPath"), sha.ToLowerInvariant(), S(v, "Publisher"), S(v, "ProductName"), S(v, "Version"), S(v, "LinkDate"), S(v, "Name"), S(v, "Size"), S(v, "ProgramId") });
            }
            return o;
        }
    }


    // Spreadsheet-safe CSV cells, the same rule as V73-CsvSafe.ps1.
    public static class CsvSafe
    {
        static readonly System.Text.RegularExpressions.Regex Risky = new System.Text.RegularExpressions.Regex("^'*[=+\\-@\\t\\r]");
        static readonly System.Text.RegularExpressions.Regex Number = new System.Text.RegularExpressions.Regex("^[+-]?(\\d+([.,]\\d+)*|\\d*[.,]\\d+)([eE][+-]?\\d+)?$");
        static readonly System.Text.RegularExpressions.Regex Marked = new System.Text.RegularExpressions.Regex("^'+[=+\\-@\\t\\r]");
        public static string To(string v) { if (string.IsNullOrEmpty(v)) return v; return Risky.IsMatch(v) && !Number.IsMatch(v) ? "'" + v : v; }
        public static string From(string v) { if (string.IsNullOrEmpty(v)) return v; return Marked.IsMatch(v) ? v.Substring(1) : v; }
        public static string Quote(string v) { return "\"" + (To(v) ?? "").Replace("\"", "\"\"") + "\""; }
    }

    // Rebuilds a matter's records.csv from its sources and collections (the job of Update-RcRecords), for large
    // matters. Same rules: first copy of a RecordId wins; sorted by Start, SourceCode, RecordId; every record gets
    // its UTC time, the time as its source showed it, and a hold when its source zone is unknown or the time did
    // not exist (clocks went forward); a time that happened twice keeps the standard-time reading and says so.
    public class MergeResult { public int Records; public int Held; public int Duplicates; public List<int> PerFile = new List<int>(); }
    public static class RecordMerge
    {
        static readonly System.Text.RegularExpressions.Regex OldNote = new System.Text.RegularExpressions.Regex("(; )?approx: clock-change hour[^;]*");
        public static MergeResult Merge(string[] files, string outCsv, string[] columns, TimeZoneInfo caseTz, string caseWord, Dictionary<string, TimeZoneInfo> sourceZones, Dictionary<string, string> sourceWords)
        {
            MergeResult res = new MergeResult();
            Dictionary<string, int> col = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase); for (int i = 0; i < columns.Length; i++) col[columns[i]] = i;
            List<string[]> rows = new List<string[]>(); HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            int cId = col["RecordId"];
            foreach (string f in files)
            {
                int n = 0;
                using (StreamReader r = new StreamReader(f, Encoding.UTF8, true))
                {
                    List<string> head = TimelineIndex.ReadCsv(r); if (head == null) { res.PerFile.Add(0); continue; }
                    int[] map = new int[head.Count]; for (int i = 0; i < head.Count; i++) { int x; map[i] = col.TryGetValue(head[i].Trim('\uFEFF'), out x) ? x : -1; }
                    List<string> v;
                    while ((v = TimelineIndex.ReadCsv(r)) != null)
                    {
                        if (v.Count == 1 && v[0].Length == 0) continue;
                        string[] o = new string[columns.Length]; for (int i = 0; i < o.Length; i++) o[i] = "";
                        for (int i = 0; i < v.Count && i < map.Length; i++) if (map[i] >= 0) o[map[i]] = CsvSafe.From(v[i]);
                        n++;
                        if (!seen.Add(o[cId])) { res.Duplicates++; continue; }
                        rows.Add(o);
                    }
                }
                res.PerFile.Add(n);
            }
            int cStart = col["Start"], cSrc = col["SourceCode"];
            rows.Sort(delegate (string[] a, string[] b) { int k = string.Compare(a[cStart], b[cStart], StringComparison.OrdinalIgnoreCase); if (k != 0) return k; k = string.Compare(a[cSrc], b[cSrc], StringComparison.OrdinalIgnoreCase); return k != 0 ? k : string.Compare(a[cId], b[cId], StringComparison.OrdinalIgnoreCase); });
            int cEnd = col["End"], cPrec = col["Precision"], cAppr = col["Approximate"], cUtc = col["Utc"], cUtcE = col["UtcEnd"], cRz = col["RecordedZone"], cRt = col["RecordedTime"], cHold = col["Hold"];
            foreach (string[] o in rows)
            {
                o[cAppr] = OldNote.Replace(o[cAppr], ""); o[cHold] = "";
                string code = o[cSrc]; bool isSrc = sourceZones.ContainsKey(code); TimeZoneInfo ztz = isSrc ? sourceZones[code] : null;
                if (isSrc && ztz == null) { o[cHold] = "Set the time zone for source " + code; o[cRz] = "not known"; o[cUtc] = ""; o[cUtcE] = ""; o[cRt] = o[cStart]; res.Held++; continue; }
                if (ztz == null) ztz = caseTz;
                o[cRz] = isSrc ? sourceWords[code] : caseWord; o[cUtc] = ""; o[cUtcE] = ""; o[cRt] = o[cStart];
                if (o[cStart].Length == 0 || o[cPrec] == "date only") continue;
                bool gap = false;
                for (int pass = 0; pass < 2; pass++)
                {
                    int src = pass == 0 ? cStart : cEnd; int dst = pass == 0 ? cUtc : cUtcE; string val = o[src]; if (val.Length == 0) continue;
                    DateTime d; if (!DateTime.TryParseExact(val, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out d)) continue;
                    d = DateTime.SpecifyKind(d, DateTimeKind.Unspecified);
                    if (caseTz.IsInvalidTime(d)) { gap = true; o[cHold] = (pass == 0 ? "Start" : "End") + " time " + val + " did not happen in " + caseWord + " time (clocks went forward); check the source"; o[cUtc] = ""; o[cUtcE] = ""; break; }
                    if (pass == 0 && caseTz.IsAmbiguousTime(d))
                    {
                        List<string> alt = new List<string>(); foreach (TimeSpan off in caseTz.GetAmbiguousTimeOffsets(d)) alt.Add(new DateTimeOffset(d, off).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
                        alt.Sort(StringComparer.Ordinal); string note = "approx: clock-change hour, either " + string.Join(" or ", alt.ToArray()) + " UTC";
                        o[cAppr] = o[cAppr].Length > 0 ? o[cAppr] + "; " + note : note;
                    }
                    DateTime u = TimeZoneInfo.ConvertTimeToUtc(d, caseTz);
                    o[dst] = u.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
                    if (pass == 0) o[cRt] = TimeZoneInfo.ConvertTimeFromUtc(u, ztz).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
                }
                if (gap) res.Held++;
            }
            string tmp = outCsv + ".tmp";
            using (StreamWriter w = new StreamWriter(tmp, false, new UTF8Encoding(true)))
            {
                List<string> h = new List<string>(); foreach (string c in columns) h.Add("\"" + c + "\""); w.Write(string.Join(",", h.ToArray())); w.Write("\r\n");
                StringBuilder sb = new StringBuilder();
                foreach (string[] o in rows) { sb.Length = 0; for (int i = 0; i < o.Length; i++) { if (i > 0) sb.Append(','); sb.Append(CsvSafe.Quote(o[i])); } sb.Append("\r\n"); w.Write(sb.ToString()); }
            }
            if (File.Exists(outCsv)) File.Delete(outCsv); File.Move(tmp, outCsv);
            res.Records = rows.Count; return res;
        }
    }

    public class TimelineResult
    {
        public int Total; public int Scanned;
        public List<string[]> Rows = new List<string[]>();
        public SortedDictionary<string, int> Buckets = new SortedDictionary<string, int>(StringComparer.Ordinal);
        public Dictionary<string, int> Kinds = new Dictionary<string, int>();
        public Dictionary<string, int> Sources = new Dictionary<string, int>();
        public Dictionary<string, int> Accounts = new Dictionary<string, int>();
        public Dictionary<string, int> Computers = new Dictionary<string, int>();
    }

    public static class TimelineIndex
    {
        // Index columns (tab separated, one record per line, sorted by SortKey):
        public static readonly string[] Columns = { "SortKey", "Utc", "Start", "End", "Kind", "Side", "Computer", "Account", "Address", "Action", "Detail", "SourceCode", "RecordId", "Approximate", "Hold", "Program", "SourceRef" };
        static string Clean(string s, int max) { if (s == null) return ""; s = s.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '); return s.Length > max ? s.Substring(0, max) : s; }

        // Reads one CSV record (RFC 4180, fields may hold quotes and line breaks).
        public static List<string> ReadCsv(TextReader r)
        {
            int c = r.Read(); if (c == -1) return null;
            List<string> f = new List<string>(); StringBuilder sb = new StringBuilder(); bool q = false;
            while (true)
            {
                if (c == -1) { f.Add(sb.ToString()); return f; }
                char ch = (char)c;
                if (q)
                {
                    if (ch == '"') { if (r.Peek() == '"') { r.Read(); sb.Append('"'); } else q = false; }
                    else sb.Append(ch);
                }
                else if (ch == '"') q = true;
                else if (ch == ',') { f.Add(sb.ToString()); sb.Length = 0; }
                else if (ch == '\n') { f.Add(sb.ToString()); return f; }
                else if (ch != '\r') sb.Append(ch);
                c = r.Read();
            }
        }
        static string Program(string action)
        {
            if (string.IsNullOrEmpty(action)) return "";
            int i = action.IndexOf(".exe", StringComparison.OrdinalIgnoreCase); if (i < 0) return "";
            int s = action.LastIndexOfAny(new char[] { ' ', '\\', '/', ':', '"' }, i); string p = action.Substring(s + 1, i + 4 - s - 1);
            return p.ToLowerInvariant();
        }

        // records.csv -> <dir>\timeline.tsv (sorted) + timeline.hours (first byte offset of each hour).
        public static int Build(string recordsCsv, string dir)
        {
            List<string[]> rows = new List<string[]>();
            using (StreamReader r = new StreamReader(recordsCsv, Encoding.UTF8, true))
            {
                List<string> head = ReadCsv(r); if (head == null) head = new List<string>();
                Dictionary<string, int> ix = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < head.Count; i++) ix[head[i].Trim('\uFEFF')] = i;
                string[] want = { "Utc", "Start", "End", "Kind", "Side", "Computer", "Account", "Address", "Action", "Detail", "SourceCode", "RecordId", "Approximate", "Hold", "SourceRef" };
                int[] map = new int[want.Length]; for (int i = 0; i < want.Length; i++) { int x; map[i] = ix.TryGetValue(want[i], out x) ? x : -1; }
                List<string> f;
                while ((f = ReadCsv(r)) != null)
                {
                    if (f.Count == 1 && f[0].Length == 0) continue;
                    string[] o = new string[Columns.Length];
                    for (int i = 0; i < want.Length; i++) { string v = map[i] >= 0 && map[i] < f.Count ? CsvSafe.From(f[map[i]]) : ""; int at = want[i] == "SourceRef" ? 16 : i + 1; o[at] = Clean(v, want[i] == "Detail" ? 300 : 400); }
                    // held records (no reliable UTC) sort by their recorded local time, after real UTC times of the same text
                    o[0] = o[1].Length > 0 ? o[1] : (o[2].Length > 0 ? o[2] + "~" : "~");
                    o[15] = Program(o[9]);
                    rows.Add(o);
                }
            }
            rows.Sort(delegate (string[] a, string[] c) { int k = string.CompareOrdinal(a[0], c[0]); return k != 0 ? k : string.CompareOrdinal(a[12], c[12]); });
            Directory.CreateDirectory(dir);
            string tsv = Path.Combine(dir, "timeline.tsv"); string hrs = Path.Combine(dir, "timeline.hours");
            using (FileStream fs = new FileStream(tsv + ".tmp", FileMode.Create, FileAccess.Write))
            using (StreamWriter w = new StreamWriter(fs, new UTF8Encoding(false)))
            using (StreamWriter hw = new StreamWriter(hrs + ".tmp", false, new UTF8Encoding(false)))
            {
                w.Write(string.Join("\t", Columns)); w.Write('\n'); w.Flush();
                string lastHour = null;
                foreach (string[] o in rows)
                {
                    string hour = o[0].Length >= 13 && o[0][4] == '-' ? o[0].Substring(0, 13) : "~";
                    if (hour != lastHour) { w.Flush(); hw.Write(hour + "\t" + fs.Position + "\n"); lastHour = hour; }
                    w.Write(string.Join("\t", o)); w.Write('\n');
                }
            }
            if (File.Exists(tsv)) File.Delete(tsv); File.Move(tsv + ".tmp", tsv);
            if (File.Exists(hrs)) File.Delete(hrs); File.Move(hrs + ".tmp", hrs);
            return rows.Count;
        }

        // The whole index as a readable CSV (case-zone time first), with the technician's pins, tags and notes.
        // marks: RecordId -> { pinned "yes"/"", tags, note }. Returns rows written.
        public static int ExportCsv(string dir, string outCsv, string zoneWord, Dictionary<string, string[]> marks)
        {
            int n = 0; string tsv = Path.Combine(dir, "timeline.tsv");
            using (StreamWriter w = new StreamWriter(outCsv, false, new UTF8Encoding(true)))
            {
                string[] head = { "Time (" + zoneWord + ")", "UTC", "End (" + zoneWord + ")", "Kind", "Side", "Computer", "Account", "Address", "What happened", "Detail", "Source", "Where in the source", "Record ID", "Time note", "Held (not compared)", "Pinned", "Tags", "Examiner note" };
                List<string> h = new List<string>(); foreach (string x in head) h.Add(CsvSafe.Quote(x)); w.Write(string.Join(",", h.ToArray())); w.Write("\r\n");
                if (!File.Exists(tsv)) return 0;
                using (StreamReader r = new StreamReader(tsv, new UTF8Encoding(false)))
                {
                    r.ReadLine(); string line; StringBuilder sb = new StringBuilder();
                    while ((line = r.ReadLine()) != null)
                    {
                        string[] o = line.Split('\t'); if (o.Length < Columns.Length) continue;
                        string[] mk; if (!marks.TryGetValue(o[12], out mk)) mk = new string[] { "", "", "" };
                        string[] v = { o[2], o[1], o[3], o[4], o[5], o[6], o[7], o[8], o[9], o[10], o[11], o[16], o[12], o[13], o[14], mk[0], mk[1], mk[2] };
                        sb.Length = 0; for (int i = 0; i < v.Length; i++) { if (i > 0) sb.Append(','); sb.Append(CsvSafe.Quote(v[i])); } sb.Append("\r\n"); w.Write(sb.ToString()); n++;
                    }
                }
            }
            return n;
        }
        // Rows of the index for the given record IDs (pinned records for the report), in time order.
        public static List<string[]> Pick(string dir, string[] ids)
        {
            HashSet<string> want = new HashSet<string>(ids, StringComparer.Ordinal); List<string[]> o = new List<string[]>();
            string tsv = Path.Combine(dir, "timeline.tsv"); if (!File.Exists(tsv) || want.Count == 0) return o;
            using (StreamReader r = new StreamReader(tsv, new UTF8Encoding(false))) { r.ReadLine(); string line; while ((line = r.ReadLine()) != null) { string[] x = line.Split('\t'); if (x.Length >= Columns.Length && want.Contains(x[12])) o.Add(x); } }
            return o;
        }
        static void Inc(Dictionary<string, int> d, string k) { if (k == null) k = ""; int n; d.TryGetValue(k, out n); d[k] = n + 1; }
        static bool In(string[] set, string v) { if (set == null || set.Length == 0) return true; foreach (string s in set) { if (string.Equals(s, v, StringComparison.OrdinalIgnoreCase)) return true; } return false; }

        // fromUtc/toUtc: "yyyy-MM-dd HH:mm:ss" (empty = open). bucket: 13 = per hour, 10 = per day, 16 = per minute.
        public static TimelineResult Query(string dir, string fromUtc, string toUtc, string[] kinds, string[] sources, string[] accounts, string[] computers, string program, string text, bool includeHeld, int skip, int take, int bucket)
        {
            TimelineResult res = new TimelineResult();
            string tsv = Path.Combine(dir, "timeline.tsv"); if (!File.Exists(tsv)) return res;
            long start = 0;
            if (!string.IsNullOrEmpty(fromUtc) && File.Exists(Path.Combine(dir, "timeline.hours")))
            {
                string fh = fromUtc.Length >= 13 ? fromUtc.Substring(0, 13) : fromUtc;
                foreach (string line in File.ReadAllLines(Path.Combine(dir, "timeline.hours")))
                {
                    int t = line.IndexOf('\t'); if (t < 0) continue; string h = line.Substring(0, t);
                    if (string.CompareOrdinal(h, fh) <= 0 && h != "~") start = long.Parse(line.Substring(t + 1), CultureInfo.InvariantCulture); else break;
                }
            }
            string pl = string.IsNullOrEmpty(program) ? null : program.ToLowerInvariant();
            string tl = string.IsNullOrEmpty(text) ? null : text.ToLowerInvariant();
            using (FileStream fs = new FileStream(tsv, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                StreamReader r = new StreamReader(fs, new UTF8Encoding(false));
                if (start > 0) { fs.Seek(start, SeekOrigin.Begin); r.DiscardBufferedData(); } else r.ReadLine();
                string line;
                while ((line = r.ReadLine()) != null)
                {
                    res.Scanned++;
                    string[] o = line.Split('\t'); if (o.Length < Columns.Length) continue;
                    bool held = o[1].Length == 0;
                    if (held) { if (!includeHeld) continue; }
                    else
                    {
                        if (!string.IsNullOrEmpty(fromUtc) && string.CompareOrdinal(o[1], fromUtc) < 0) continue;
                        if (!string.IsNullOrEmpty(toUtc) && string.CompareOrdinal(o[1], toUtc) > 0) { if (!includeHeld) break; continue; }
                    }
                    if (!In(kinds, o[4]) || !In(sources, o[11]) || !In(accounts, o[7]) || !In(computers, o[6])) continue;
                    if (pl != null && o[15].IndexOf(pl, StringComparison.Ordinal) < 0 && o[9].ToLowerInvariant().IndexOf(pl, StringComparison.Ordinal) < 0) continue;
                    if (tl != null && line.ToLowerInvariant().IndexOf(tl, StringComparison.Ordinal) < 0) continue;
                    res.Total++;
                    if (res.Total > skip && res.Rows.Count < take) res.Rows.Add(o);
                    string bk = held ? "held" : (o[1].Length >= bucket ? o[1].Substring(0, bucket) : o[1]); int n; res.Buckets.TryGetValue(bk, out n); res.Buckets[bk] = n + 1;
                    Inc(res.Kinds, o[4]); Inc(res.Sources, o[11]); Inc(res.Accounts, o[7]); Inc(res.Computers, o[6]);
                }
            }
            return res;
        }
    }
}
