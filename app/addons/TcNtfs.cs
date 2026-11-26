// traceCORE 7.2 - read-only NTFS reader (our own code, no third-party licence).
// Opens a volume (\\.\C:) or a disk image and reads the master file table directly, so traceCORE can:
//  - copy locked files ($MFT, registry hives, SRUDB.dat, the page file) without the file being opened,
//  - list file records that are no longer in use (deleted files) with their name, path, size and times,
//  - recover a deleted file's contents when its data is still in the record (small files) or its clusters
//    are still marked free in $Bitmap (not overwritten),
//  - read the USN change journal ($Extend\$UsnJrnl:$J), which records when files were deleted.
// Nothing is ever written to the volume: it is opened for reading only, with sharing so Windows keeps working.
// C# 5 so it compiles with the compiler that ships with .NET Framework 4.x (Add-Type in Windows PowerShell 5.1).
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TraceCore
{
    public class NtfsRun { public long Vcn; public long Lcn; public long Length; public bool Sparse; }

    public class NtfsEntry
    {
        public long Record; public int Sequence; public bool InUse; public bool Directory; public long BaseRecord;
        public string Name = ""; public long ParentRecord = -1; public int ParentSequence;
        public DateTime Created, Modified, MftModified, Accessed;          // $STANDARD_INFORMATION (UTC)
        public DateTime FnCreated, FnModified, FnMftModified, FnAccessed;  // $FILE_NAME (UTC)
        public long Size; public bool DataSizeSet; public bool Resident; public byte[] ResidentData; public bool Compressed; public bool Encrypted;
        public List<NtfsRun> Runs = new List<NtfsRun>(); public bool HasAttributeList;
        public string Path = "";
    }

    public class UsnEntry
    {
        public long Usn; public DateTime Time; public long FileRecord; public int FileSequence;
        public long ParentRecord; public int ParentSequence; public uint Reason; public uint Attributes; public string Name = "";
        public string Reasons { get { return Volume.DescribeReason(Reason); } }
    }

    public class Volume : IDisposable
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disposition, uint flags, IntPtr template);

        Stream s; long baseOffset;
        public int BytesPerSector, SectorsPerCluster, ClusterSize, RecordSize; public long MftCluster, TotalClusters;
        List<NtfsRun> mftRuns = new List<NtfsRun>(); public long RecordCount;
        byte[] bitmap;
        public string Source;

        public Volume(string path) : this(path, 0) { }
        public Volume(string path, long offset)
        {
            Source = path; baseOffset = offset;
            if (path.StartsWith(@"\\.\") || path.StartsWith(@"\\?\GLOBALROOT", StringComparison.OrdinalIgnoreCase))
            {
                // GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, OPEN_EXISTING
                SafeFileHandle h = CreateFile(path, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
                if (h.IsInvalid) throw new IOException("Could not open " + path + " for reading (Windows error " + Marshal.GetLastWin32Error() + "). Run as administrator.");
                s = new FileStream(h, FileAccess.Read, 1 << 20);
            }
            else s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20);
            byte[] boot = ReadRaw(0, 512);
            if (Encoding.ASCII.GetString(boot, 3, 4) != "NTFS") throw new InvalidDataException(path + " is not an NTFS volume.");
            BytesPerSector = BitConverter.ToUInt16(boot, 0x0B); SectorsPerCluster = boot[0x0D];
            if (SectorsPerCluster > 0x80) SectorsPerCluster = 1 << (256 - SectorsPerCluster);
            ClusterSize = BytesPerSector * SectorsPerCluster;
            TotalClusters = BitConverter.ToInt64(boot, 0x28) / SectorsPerCluster;
            MftCluster = BitConverter.ToInt64(boot, 0x30);
            sbyte c = unchecked((sbyte)boot[0x40]);
            RecordSize = c > 0 ? c * ClusterSize : 1 << (-c);
            // $MFT's own record gives the runs of the whole table (and $ATTRIBUTE_LIST when it is fragmented).
            byte[] rec0 = ReadRaw(MftCluster * ClusterSize, RecordSize);
            NtfsEntry m = ParseRecord(rec0, 0);
            if (m == null) throw new InvalidDataException("The $MFT record could not be read.");
            mftRuns = m.Runs;
            if (m.HasAttributeList) mftRuns = ResolveDataRuns(m, rec0);
            RecordCount = m.Size / RecordSize;
        }

        public void Dispose() { if (s != null) s.Dispose(); s = null; }

        // Sector-aligned read (raw devices refuse unaligned reads).
        public byte[] ReadRaw(long offset, int count)
        {
            int sec = BytesPerSector > 0 ? BytesPerSector : 512;
            long start = offset - (offset % sec); long end = offset + count; if (end % sec != 0) end += sec - (end % sec);
            byte[] buf = new byte[end - start];
            s.Seek(baseOffset + start, SeekOrigin.Begin);
            int got = 0; while (got < buf.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) break; got += n; }
            byte[] r = new byte[count]; Buffer.BlockCopy(buf, (int)(offset - start), r, 0, Math.Min(count, Math.Max(0, got - (int)(offset - start))));
            return r;
        }

        long VcnToOffset(List<NtfsRun> runs, long byteInStream)
        {
            long vcn = byteInStream / ClusterSize;
            foreach (NtfsRun r in runs) if (vcn >= r.Vcn && vcn < r.Vcn + r.Length) { if (r.Sparse) return -1; return (r.Lcn + (vcn - r.Vcn)) * ClusterSize + (byteInStream % ClusterSize); }
            return -2;
        }

        public byte[] ReadRecordBytes(long n)
        {
            long off = VcnToOffset(mftRuns, n * RecordSize);
            if (off < 0) return null;
            return ReadRaw(off, RecordSize);
        }

        public NtfsEntry ReadRecord(long n) { byte[] b = ReadRecordBytes(n); return b == null ? null : ParseRecord(b, n); }

        static DateTime Ft(byte[] b, int o)
        {
            long v = BitConverter.ToInt64(b, o);
            if (v <= 0 || v > 2650467743999999999L) return DateTime.MinValue;
            try { return DateTime.FromFileTimeUtc(v); } catch { return DateTime.MinValue; }
        }

        public static bool Fixup(byte[] b, int sectorStride)
        {
            int usaOff = BitConverter.ToUInt16(b, 4), usaCount = BitConverter.ToUInt16(b, 6);
            if (usaCount < 2 || usaOff + usaCount * 2 > b.Length) return false;
            int stride = (usaCount - 1) > 0 ? b.Length / (usaCount - 1) : 512;
            for (int i = 1; i < usaCount; i++)
            {
                int p = i * stride - 2; if (p + 1 >= b.Length) break;
                if (b[p] != b[usaOff] || b[p + 1] != b[usaOff + 1]) return false;   // torn write: record not trusted
                b[p] = b[usaOff + i * 2]; b[p + 1] = b[usaOff + i * 2 + 1];
            }
            return true;
        }

        public static List<NtfsRun> DecodeRuns(byte[] b, int o, int end, long startVcn)
        {
            List<NtfsRun> runs = new List<NtfsRun>(); long vcn = startVcn, lcn = 0;
            while (o < end && b[o] != 0)
            {
                int lenSize = b[o] & 0x0F, offSize = (b[o] >> 4) & 0x0F; o++;
                if (lenSize == 0 || lenSize > 8 || offSize > 8 || o + lenSize + offSize > end) break;
                long len = 0; for (int i = 0; i < lenSize; i++) len |= (long)b[o + i] << (8 * i); o += lenSize;
                NtfsRun r = new NtfsRun(); r.Vcn = vcn; r.Length = len;
                if (offSize == 0) r.Sparse = true;
                else
                {
                    long d = 0; for (int i = 0; i < offSize; i++) d |= (long)b[o + i] << (8 * i);
                    if ((b[o + offSize - 1] & 0x80) != 0) for (int i = offSize; i < 8; i++) d |= (long)0xFF << (8 * i);
                    o += offSize; lcn += d; r.Lcn = lcn;
                }
                runs.Add(r); vcn += len;
            }
            return runs;
        }

        public NtfsEntry ParseRecord(byte[] b, long n)
        {
            if (b == null || b.Length < 48 || b[0] != 'F' || b[1] != 'I' || b[2] != 'L' || b[3] != 'E') return null;
            if (!Fixup(b, BytesPerSector)) return null;
            NtfsEntry e = new NtfsEntry(); e.Record = n;
            e.Sequence = BitConverter.ToUInt16(b, 0x10);
            int flags = BitConverter.ToUInt16(b, 0x16); e.InUse = (flags & 1) != 0; e.Directory = (flags & 2) != 0;
            e.BaseRecord = BitConverter.ToInt64(b, 0x20) & 0xFFFFFFFFFFFFL;
            int a = BitConverter.ToUInt16(b, 0x14); int bestNs = -1;
            while (a + 16 <= b.Length)
            {
                uint type = BitConverter.ToUInt32(b, a); if (type == 0xFFFFFFFF || type == 0) break;
                int len = (int)BitConverter.ToUInt32(b, a + 4); if (len <= 0 || a + len > b.Length) break;
                bool nonRes = b[a + 8] != 0; int nameLen = b[a + 9]; int nameOff = BitConverter.ToUInt16(b, a + 10);
                int aflags = BitConverter.ToUInt16(b, a + 12);
                string aname = nameLen > 0 ? Encoding.Unicode.GetString(b, a + nameOff, nameLen * 2) : "";
                if (!nonRes)
                {
                    int vlen = (int)BitConverter.ToUInt32(b, a + 16); int voff = BitConverter.ToUInt16(b, a + 20); int v = a + voff;
                    if (v + vlen > b.Length) { a += len; continue; }
                    if (type == 0x10 && vlen >= 32) { e.Created = Ft(b, v); e.Modified = Ft(b, v + 8); e.MftModified = Ft(b, v + 16); e.Accessed = Ft(b, v + 24); }
                    else if (type == 0x20) e.HasAttributeList = true;
                    else if (type == 0x30 && vlen >= 66)
                    {
                        int ns = b[v + 65]; int fl = b[v + 64];
                        int rank = ns == 3 ? 4 : ns == 1 ? 3 : ns == 0 ? 2 : 1;   // prefer the Win32 name over the 8.3 DOS name
                        if (rank > bestNs && v + 66 + fl * 2 <= b.Length)
                        {
                            bestNs = rank;
                            long pref = BitConverter.ToInt64(b, v);
                            e.ParentRecord = pref & 0xFFFFFFFFFFFFL; e.ParentSequence = (int)((pref >> 48) & 0xFFFF);
                            e.FnCreated = Ft(b, v + 8); e.FnModified = Ft(b, v + 16); e.FnMftModified = Ft(b, v + 24); e.FnAccessed = Ft(b, v + 32);
                            if (!e.DataSizeSet) e.Size = BitConverter.ToInt64(b, v + 56);
                            e.Name = Encoding.Unicode.GetString(b, v + 66, fl * 2);
                        }
                    }
                    else if (type == 0x80 && aname.Length == 0)
                    {
                        e.Resident = true; e.Size = vlen; e.DataSizeSet = true; e.ResidentData = new byte[vlen]; Buffer.BlockCopy(b, v, e.ResidentData, 0, vlen);
                    }
                }
                else if (type == 0x20) e.HasAttributeList = true;   // 7.2.1: a long list is itself non-resident
                else if (type == 0x80 && aname.Length == 0)
                {
                    long startVcn = BitConverter.ToInt64(b, a + 16);
                    int ro = BitConverter.ToUInt16(b, a + 32);
                    if (startVcn == 0) { e.Size = BitConverter.ToInt64(b, a + 48); e.DataSizeSet = true; }
                    e.Compressed = (aflags & 0x0001) != 0; e.Encrypted = (aflags & 0x4000) != 0;
                    e.Runs.AddRange(DecodeRuns(b, a + ro, a + len, startVcn));
                }
                a += len;
            }
            return e;
        }

        // When a record has $ATTRIBUTE_LIST, its $DATA runs can continue in extension records.
        List<NtfsRun> ResolveDataRuns(NtfsEntry baseEntry, byte[] baseBytes)
        {
            List<NtfsRun> all = new List<NtfsRun>(baseEntry.Runs);
            int a = BitConverter.ToUInt16(baseBytes, 0x14);
            while (a + 16 <= baseBytes.Length)
            {
                uint type = BitConverter.ToUInt32(baseBytes, a); if (type == 0xFFFFFFFF || type == 0) break;
                int len = (int)BitConverter.ToUInt32(baseBytes, a + 4); if (len <= 0) break;
                if (type == 0x20)
                {
                    byte[] list = null;
                    if (baseBytes[a + 8] == 0) { int vlen = (int)BitConverter.ToUInt32(baseBytes, a + 16); int voff = BitConverter.ToUInt16(baseBytes, a + 20); list = new byte[vlen]; Buffer.BlockCopy(baseBytes, a + voff, list, 0, vlen); }
                    else { int ro = BitConverter.ToUInt16(baseBytes, a + 32); List<NtfsRun> lr = DecodeRuns(baseBytes, a + ro, a + len, 0); long sz = BitConverter.ToInt64(baseBytes, a + 48); list = ReadRuns(lr, sz); }
                    HashSet<long> seen = new HashSet<long>();
                    int p = 0;
                    while (list != null && p + 26 <= list.Length)
                    {
                        uint t = BitConverter.ToUInt32(list, p); int l = BitConverter.ToUInt16(list, p + 4); if (l == 0) break;
                        int nl = list[p + 6]; long recRef = BitConverter.ToInt64(list, p + 16) & 0xFFFFFFFFFFFFL;
                        if (t == 0x80 && nl == 0 && recRef != baseEntry.Record && seen.Add(recRef))
                        {
                            // read the extension record through the runs known so far
                            // (only $MFT's own record is found through its own runs; every other file's records are found through $MFT's runs.
                            //  7.2.1: other files used their own data runs here, so a fragmented hive copied only its first pieces)
                            long off = VcnToOffset((baseEntry.Record == 0 && all.Count > 0) ? all : mftRuns, recRef * RecordSize);
                            if (off >= 0)
                            {
                                NtfsEntry ext = ParseRecord(ReadRaw(off, RecordSize), recRef);
                                if (ext != null)
                                {
                                    foreach (NtfsRun r in ext.Runs) all.Add(r);
                                    // 7.2.1: when the first $DATA piece lives in an extension record, its real size is there too
                                    // (the base record only has the $FILE_NAME copy, which Windows does not keep current).
                                    if (ext.Runs.Count > 0 && ext.Runs[0].Vcn == 0 && ext.DataSizeSet) { baseEntry.Size = ext.Size; baseEntry.DataSizeSet = true; baseEntry.Compressed = ext.Compressed; baseEntry.Encrypted = ext.Encrypted; }
                                }
                            }
                        }
                        p += l;
                    }
                }
                a += len;
            }
            all.Sort(delegate (NtfsRun x, NtfsRun y) { return x.Vcn.CompareTo(y.Vcn); });
            return all;
        }

        public byte[] ReadRuns(List<NtfsRun> runs, long size)
        {
            if (size > int.MaxValue) throw new IOException("Too large to read into memory.");
            byte[] r = new byte[size]; long done = 0;
            foreach (NtfsRun run in runs)
            {
                long bytes = Math.Min(run.Length * (long)ClusterSize, size - done); if (bytes <= 0) break;
                if (!run.Sparse) { byte[] chunk = ReadRaw(run.Lcn * ClusterSize, (int)bytes); Buffer.BlockCopy(chunk, 0, r, (int)done, (int)bytes); }
                done += bytes;
            }
            return r;
        }

        // Streams a file's data to a destination file. Returns bytes written. Sparse ranges become zeros.
        public long CopyTo(NtfsEntry e, string dest, long maxBytes)
        {
            // 7.2.1: resolve $ATTRIBUTE_LIST first, so the size (and compressed/encrypted flags) come from the real $DATA.
            // On the first real run the SOFTWARE hive (heavily fragmented, so its $DATA is in extension records) came out 0 bytes.
            List<NtfsRun> runs = e.Runs;
            if (!e.Resident && e.HasAttributeList) { byte[] rb = ReadRecordBytes(e.Record); if (rb != null && Fixup(rb, BytesPerSector)) runs = ResolveDataRuns(e, rb); }
            if (e.Compressed) throw new NotSupportedException("compressed by NTFS");
            if (e.Encrypted) throw new NotSupportedException("encrypted by EFS");
            long size = e.Size; if (maxBytes > 0 && size > maxBytes) throw new IOException("larger than the limit (" + size + " bytes)");
            if (!e.Resident && size == 0 && runs != null && runs.Count > 0) throw new IOException("the file record gives no data size; not copied");
            using (FileStream o = new FileStream(dest, FileMode.Create, FileAccess.Write))
            {
                if (e.Resident) { if (e.ResidentData != null) o.Write(e.ResidentData, 0, e.ResidentData.Length); return o.Length; }
                long done = 0; byte[] zero = new byte[ClusterSize];
                foreach (NtfsRun run in runs)
                {
                    for (long c = 0; c < run.Length && done < size; )
                    {
                        long take = Math.Min(Math.Min(run.Length - c, 256), (size - done + ClusterSize - 1) / ClusterSize);
                        int bytes = (int)Math.Min(take * ClusterSize, size - done);
                        if (run.Sparse) { for (int i = 0; i < bytes; i += zero.Length) o.Write(zero, 0, Math.Min(zero.Length, bytes - i)); }
                        else { byte[] chunk = ReadRaw((run.Lcn + c) * ClusterSize, bytes); o.Write(chunk, 0, bytes); }
                        done += bytes; c += take;
                    }
                    if (done >= size) break;
                }
                return done;
            }
        }

        void LoadBitmap()
        {
            if (bitmap != null) return;
            NtfsEntry b = ReadRecord(6);
            if (b == null) throw new InvalidDataException("$Bitmap could not be read.");
            bitmap = b.Resident ? b.ResidentData : ReadRuns(b.Runs, b.Size);
        }

        public bool ClusterInUse(long lcn) { LoadBitmap(); long i = lcn / 8; if (i < 0 || i >= bitmap.Length) return true; return (bitmap[i] & (1 << (int)(lcn % 8))) != 0; }

        // How much of a deleted file's data has been reused since: 0 = none (recoverable), 1 = all.
        public double OverwrittenShare(NtfsEntry e)
        {
            if (e.Resident) return 0; long total = 0, used = 0;
            foreach (NtfsRun r in e.Runs) { if (r.Sparse) continue; for (long c = 0; c < r.Length; c++) { total++; if (ClusterInUse(r.Lcn + c)) used++; } }
            return total == 0 ? 0 : (double)used / total;
        }

        // All records in table order, read 1 MB at a time along the $MFT runs (fast on a live disk).
        public IEnumerable<KeyValuePair<long, byte[]>> EnumerateRecords()
        {
            long recNo = 0;
            foreach (NtfsRun run in mftRuns)
            {
                if (run.Sparse) { recNo += run.Length * ClusterSize / RecordSize; continue; }
                long bytesLeft = run.Length * ClusterSize; long pos = run.Lcn * ClusterSize;
                while (bytesLeft > 0 && recNo < RecordCount)
                {
                    int chunk = (int)Math.Min(bytesLeft, 1 << 20); chunk -= chunk % RecordSize; if (chunk <= 0) break;
                    byte[] buf = ReadRaw(pos, chunk);
                    for (int o = 0; o + RecordSize <= chunk && recNo < RecordCount; o += RecordSize)
                    {
                        byte[] rb = new byte[RecordSize]; Buffer.BlockCopy(buf, o, rb, 0, RecordSize);
                        yield return new KeyValuePair<long, byte[]>(recNo, rb); recNo++;
                    }
                    pos += chunk; bytesLeft -= chunk;
                }
            }
        }

        // Reads every record. deletedOnly = only records no longer in use (deleted files and folders).
        // Paths are built from the parent references; a parent reused since is shown as [unknown folder].
        public List<NtfsEntry> ReadAll(bool deletedOnly)
        {
            List<NtfsEntry> result = new List<NtfsEntry>();
            dirs = new Dictionary<long, NtfsEntry>(); pathCache = new Dictionary<string, string>();
            foreach (KeyValuePair<long, byte[]> kv in EnumerateRecords())
            {
                NtfsEntry e = ParseRecord(kv.Value, kv.Key);
                if (e == null || e.BaseRecord != 0 || e.Name.Length == 0) continue;
                if (e.Directory || kv.Key == 5) { NtfsEntry d = new NtfsEntry(); d.Record = e.Record; d.Sequence = e.Sequence; d.Name = e.Name; d.ParentRecord = e.ParentRecord; d.ParentSequence = e.ParentSequence; d.InUse = e.InUse; dirs[e.Record] = d; }
                if (deletedOnly && e.InUse) continue;
                if (!deletedOnly) { e.ResidentData = null; }
                result.Add(e);
            }
            foreach (NtfsEntry e in result) e.Path = BuildPath(e.ParentRecord, e.ParentSequence, dirs, pathCache) + "\\" + e.Name;
            return result;
        }

        Dictionary<long, NtfsEntry> dirs; Dictionary<string, string> pathCache;
        // Folder path (from the volume root) for a parent reference, e.g. from a change-journal record.
        public string PathOf(long parent, int parentSeq)
        {
            if (dirs == null)
            {
                dirs = new Dictionary<long, NtfsEntry>(); pathCache = new Dictionary<string, string>();
                foreach (KeyValuePair<long, byte[]> kv in EnumerateRecords())
                {
                    NtfsEntry e = ParseRecord(kv.Value, kv.Key);
                    if (e == null || e.BaseRecord != 0 || e.Name.Length == 0 || !(e.Directory || kv.Key == 5)) continue;
                    NtfsEntry d = new NtfsEntry(); d.Record = e.Record; d.Sequence = e.Sequence; d.Name = e.Name; d.ParentRecord = e.ParentRecord; d.ParentSequence = e.ParentSequence; d.InUse = e.InUse; dirs[e.Record] = d;
                }
            }
            if (parent == 5) return "";
            NtfsEntry self; string tail = "";
            if (dirs.TryGetValue(parent, out self) && (parentSeq == 0 || self.Sequence == parentSeq || self.Sequence == parentSeq + 1)) tail = "\\" + self.Name; else return "\\[unknown folder]";
            return BuildPath(self.ParentRecord, self.ParentSequence, dirs, pathCache) + tail;
        }

        string BuildPath(long parent, int parentSeq, Dictionary<long, NtfsEntry> dirs, Dictionary<string, string> cache)
        {
            List<string> parts = new List<string>(); long cur = parent; int seq = parentSeq; int depth = 0;
            string key0 = parent + ":" + parentSeq; string hit;
            if (cache.TryGetValue(key0, out hit)) return hit;
            while (cur != 5 && depth++ < 64)
            {
                NtfsEntry d;
                if (!dirs.TryGetValue(cur, out d) || (seq != 0 && d.Sequence != seq && d.Sequence != seq + 1)) { parts.Add("[unknown folder]"); break; }
                parts.Add(d.Name); cur = d.ParentRecord; seq = d.ParentSequence;
            }
            parts.Reverse();
            string p = parts.Count == 0 ? "" : "\\" + string.Join("\\", parts.ToArray());
            cache[key0] = p; return p;
        }

        // Finds an in-use file by its path from the volume root, e.g. "Windows\System32\config\SOFTWARE".
        public NtfsEntry FindPath(string rel)
        {
            string[] parts = rel.Trim('\\').Split('\\');
            long cur = 5;
            Dictionary<long, List<NtfsEntry>> children = ChildIndex();
            NtfsEntry found = null;
            foreach (string part in parts)
            {
                List<NtfsEntry> kids; found = null;
                if (!children.TryGetValue(cur, out kids)) return null;
                foreach (NtfsEntry k in kids) if (string.Equals(k.Name, part, StringComparison.OrdinalIgnoreCase)) { found = k; break; }
                if (found == null) return null; cur = found.Record;
            }
            return found == null ? null : ReadRecord(found.Record);
        }

        Dictionary<long, List<NtfsEntry>> childIndex;
        Dictionary<long, List<NtfsEntry>> ChildIndex()
        {
            if (childIndex != null) return childIndex;
            childIndex = new Dictionary<long, List<NtfsEntry>>();
            foreach (KeyValuePair<long, byte[]> kv in EnumerateRecords())
            {
                NtfsEntry e = ParseRecord(kv.Value, kv.Key);
                if (e == null || !e.InUse || e.Name.Length == 0) continue;
                // 7.2.1: a very fragmented file can have its $FILE_NAME in an extension record; index it under the base record.
                if (e.BaseRecord != 0) e.Record = e.BaseRecord;
                e.Runs = null; e.ResidentData = null;
                List<NtfsEntry> l; if (!childIndex.TryGetValue(e.ParentRecord, out l)) { l = new List<NtfsEntry>(); childIndex[e.ParentRecord] = l; } l.Add(e);
            }
            return childIndex;
        }

        // Change journal records between two UTC times. Reads only the allocated part of the sparse $J stream.
        public List<UsnEntry> ReadUsn(DateTime fromUtc, DateTime toUtc, int maxRecords)
        {
            List<UsnEntry> res = new List<UsnEntry>();
            NtfsEntry jr = null;
            Dictionary<long, List<NtfsEntry>> kids = ChildIndex(); List<NtfsEntry> l;
            if (kids.TryGetValue(11, out l)) foreach (NtfsEntry k in l) if (k.Name == "$UsnJrnl") { jr = k; break; }
            if (jr == null) return res;
            byte[] rb = ReadRecordBytes(jr.Record); if (rb == null || !Fixup(rb, BytesPerSector)) return res;
            List<NtfsRun> runs = new List<NtfsRun>(); long size = 0;
            int a = BitConverter.ToUInt16(rb, 0x14);
            while (a + 16 <= rb.Length)
            {
                uint type = BitConverter.ToUInt32(rb, a); if (type == 0xFFFFFFFF || type == 0) break;
                int len = (int)BitConverter.ToUInt32(rb, a + 4); if (len <= 0) break;
                int nameLen = rb[a + 9]; int nameOff = BitConverter.ToUInt16(rb, a + 10);
                if (type == 0x80 && nameLen == 2 && Encoding.Unicode.GetString(rb, a + nameOff, 4) == "$J" && rb[a + 8] != 0)
                {
                    long sv = BitConverter.ToInt64(rb, a + 16); if (sv == 0) size = BitConverter.ToInt64(rb, a + 48);
                    runs.AddRange(DecodeRuns(rb, a + BitConverter.ToUInt16(rb, a + 32), a + len, sv));
                }
                if (type == 0x20 && runs.Count == 0) { runs = ResolveNamedRuns(rb, "$J", out size); break; }
                a += len;
            }
            foreach (NtfsRun r in runs)
            {
                if (r.Sparse) continue;
                for (long c = 0; c < r.Length; c += 64)
                {
                    int bytes = (int)Math.Min(64, r.Length - c) * ClusterSize;
                    byte[] buf = ReadRaw((r.Lcn + c) * ClusterSize, bytes);
                    ParseUsnBuffer(buf, fromUtc, toUtc, res, maxRecords);
                    if (maxRecords > 0 && res.Count >= maxRecords) return res;
                }
            }
            return res;
        }

        List<NtfsRun> ResolveNamedRuns(byte[] baseBytes, string streamName, out long size)
        {
            size = 0; List<NtfsRun> all = new List<NtfsRun>();
            int a = BitConverter.ToUInt16(baseBytes, 0x14);
            while (a + 16 <= baseBytes.Length)
            {
                uint type = BitConverter.ToUInt32(baseBytes, a); if (type == 0xFFFFFFFF || type == 0) break;
                int len = (int)BitConverter.ToUInt32(baseBytes, a + 4); if (len <= 0) break;
                if (type == 0x20 && baseBytes[a + 8] == 0)
                {
                    int vlen = (int)BitConverter.ToUInt32(baseBytes, a + 16); int voff = BitConverter.ToUInt16(baseBytes, a + 20);
                    int p = a + voff, end = p + vlen; HashSet<long> seen = new HashSet<long>();
                    while (p + 26 <= end)
                    {
                        uint t = BitConverter.ToUInt32(baseBytes, p); int l = BitConverter.ToUInt16(baseBytes, p + 4); if (l == 0) break;
                        int nl = baseBytes[p + 6]; int no = baseBytes[p + 7];
                        string nm = nl > 0 ? Encoding.Unicode.GetString(baseBytes, p + no, nl * 2) : "";
                        long recRef = BitConverter.ToInt64(baseBytes, p + 16) & 0xFFFFFFFFFFFFL;
                        if (t == 0x80 && nm == streamName && seen.Add(recRef))
                        {
                            byte[] eb = ReadRecordBytes(recRef);
                            if (eb != null && Fixup(eb, BytesPerSector))
                            {
                                int x = BitConverter.ToUInt16(eb, 0x14);
                                while (x + 16 <= eb.Length)
                                {
                                    uint tt = BitConverter.ToUInt32(eb, x); if (tt == 0xFFFFFFFF || tt == 0) break;
                                    int ll = (int)BitConverter.ToUInt32(eb, x + 4); if (ll <= 0) break;
                                    int enl = eb[x + 9]; int eno = BitConverter.ToUInt16(eb, x + 10);
                                    if (tt == 0x80 && eb[x + 8] != 0 && enl > 0 && Encoding.Unicode.GetString(eb, x + eno, enl * 2) == streamName)
                                    {
                                        long sv = BitConverter.ToInt64(eb, x + 16); if (sv == 0) size = BitConverter.ToInt64(eb, x + 48);
                                        all.AddRange(DecodeRuns(eb, x + BitConverter.ToUInt16(eb, x + 32), x + ll, sv));
                                    }
                                    x += ll;
                                }
                            }
                        }
                        p += l;
                    }
                }
                a += len;
            }
            all.Sort(delegate (NtfsRun x1, NtfsRun y1) { return x1.Vcn.CompareTo(y1.Vcn); });
            return all;
        }

        public static void ParseUsnBuffer(byte[] buf, DateTime fromUtc, DateTime toUtc, List<UsnEntry> res, int maxRecords)
        {
            int p = 0;
            while (p + 60 <= buf.Length)
            {
                int len = (int)BitConverter.ToUInt32(buf, p);
                if (len == 0) { p = (p / 4096 + 1) * 4096; continue; }      // padding to the next page
                if (len < 60 || len > 4096 || p + len > buf.Length) { p += 8; continue; }
                int major = BitConverter.ToUInt16(buf, p + 4);
                UsnEntry u = new UsnEntry(); int o;
                if (major == 2)
                {
                    long fr = BitConverter.ToInt64(buf, p + 8), pr = BitConverter.ToInt64(buf, p + 16);
                    u.FileRecord = fr & 0xFFFFFFFFFFFFL; u.FileSequence = (int)((fr >> 48) & 0xFFFF); u.ParentRecord = pr & 0xFFFFFFFFFFFFL; u.ParentSequence = (int)((pr >> 48) & 0xFFFF);
                    o = p + 24;
                }
                else if (major == 3)
                {
                    u.FileRecord = BitConverter.ToInt64(buf, p + 8) & 0xFFFFFFFFFFFFL; u.FileSequence = BitConverter.ToUInt16(buf, p + 14);
                    u.ParentRecord = BitConverter.ToInt64(buf, p + 24) & 0xFFFFFFFFFFFFL; u.ParentSequence = BitConverter.ToUInt16(buf, p + 30);
                    o = p + 40;
                }
                else { p += 8; continue; }
                u.Usn = BitConverter.ToInt64(buf, o); u.Time = Ft(buf, o + 8); u.Reason = BitConverter.ToUInt32(buf, o + 16);
                u.Attributes = BitConverter.ToUInt32(buf, o + 28);
                int nl = BitConverter.ToUInt16(buf, o + 32), no = BitConverter.ToUInt16(buf, o + 34);
                if (p + no + nl <= buf.Length && nl > 0) u.Name = Encoding.Unicode.GetString(buf, p + no, nl);
                if (u.Time != DateTime.MinValue && u.Time >= fromUtc && u.Time < toUtc) res.Add(u);
                if (maxRecords > 0 && res.Count >= maxRecords) return;
                p += (len + 7) & ~7;
            }
        }

        public static string DescribeReason(uint r)
        {
            List<string> s = new List<string>();
            if ((r & 0x100) != 0) s.Add("created"); if ((r & 0x200) != 0) s.Add("deleted");
            if ((r & 0x1000) != 0) s.Add("renamed from"); if ((r & 0x2000) != 0) s.Add("renamed to");
            if ((r & 0x1 | r & 0x2 | r & 0x4) != 0) s.Add("data changed"); if ((r & 0x800) != 0) s.Add("security changed");
            if ((r & 0x80000000) != 0) s.Add("closed");
            return string.Join(", ", s.ToArray());
        }
    }
}
