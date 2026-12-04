// MiniGuard - 簡易ウイルス対策ソフト (Windows x86 / x64)
// 検出方式: SHA-256シグネチャ照合 / EICARテスト / 簡易ヒューリスティック
// 機能: クイック・フル・カスタムスキャン、リアルタイム監視、隔離・復元・削除
// ビルド: build.bat (Windows標準の .NET Framework 4.x の csc.exe を使用)
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using System.Windows.Forms;

namespace MiniGuard
{
    class Detection
    {
        public string Path;
        public string Name;
        public string Kind; // "マルウェア" or "疑わしい"
    }

    static class Engine
    {
        public static readonly string AppDir = AppDomain.CurrentDomain.BaseDirectory;
        public static readonly string DataDir = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MiniGuard");
        public static readonly string QuarantineDir = System.IO.Path.Combine(DataDir, "Quarantine");
        const long MaxSize = 1024L * 1024 * 1024;
        const string EicarText = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

        static Dictionary<string, string> sigs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly Regex DoubleExt = new Regex(
            @"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\s*\.(exe|scr|com|bat|cmd|js|vbs|pif)$",
            RegexOptions.IgnoreCase);
        static readonly HashSet<string> ScriptExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".wsf" };

        public static bool FastMode = false;
        static readonly HashSet<string> SkipExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flac", ".wav", ".ogg", ".m4a", ".webm",
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg",
            ".log", ".tmp", ".etl", ".pf", ".dat", ".db", ".ttf", ".otf", ".woff", ".woff2"
        };
        static ConcurrentDictionary<string, string> cache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static string cacheFile { get { return System.IO.Path.Combine(DataDir, "cache.txt"); } }
        static string CacheHeader()
        {
            string f = System.IO.Path.Combine(AppDir, "signatures.txt");
            long t = File.Exists(f) ? File.GetLastWriteTimeUtc(f).Ticks : 0;
            return "MG1|" + t + "|" + sigs.Count;
        }

        public static void LoadCache()
        {
            cache.Clear();
            try
            {
                if (!File.Exists(cacheFile)) return;
                using (StreamReader sr = new StreamReader(cacheFile, Encoding.UTF8))
                {
                    if (sr.ReadLine() != CacheHeader()) return;
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        int i = line.IndexOf('\t');
                        if (i <= 0) continue;
                        cache[line.Substring(i + 1)] = line.Substring(0, i);
                    }
                }
            }
            catch { }
        }

        public static void SaveCache()
        {
            try
            {
                using (StreamWriter sw = new StreamWriter(cacheFile, false, Encoding.UTF8))
                {
                    sw.WriteLine(CacheHeader());
                    foreach (KeyValuePair<string, string> kv in cache) sw.WriteLine(kv.Value + "\t" + kv.Key);
                }
            }
            catch { }
        }

        static string[] excl = new string[0];
        static readonly object logGate = new object();

        public static void LoadExclusions()
        {
            List<string> l = new List<string>();
            foreach (string f in new string[] { System.IO.Path.Combine(AppDir, "exclusions.txt"), System.IO.Path.Combine(DataDir, "exclusions.txt") })
            {
                try
                {
                    if (!File.Exists(f)) continue;
                    foreach (string raw in File.ReadAllLines(f))
                    {
                        string t = raw.Trim();
                        if (t.Length == 0 || t[0] == '#') continue;
                        l.Add(Environment.ExpandEnvironmentVariables(t));
                    }
                }
                catch { }
            }
            excl = l.ToArray();
        }

        public static bool IsExcluded(string path)
        {
            string[] e = excl;
            for (int i = 0; i < e.Length; i++)
            {
                string x = e[i];
                if (path.Equals(x, StringComparison.OrdinalIgnoreCase)) return true;
                if (path.StartsWith(x.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public static void AddExclusion(string path)
        {
            Directory.CreateDirectory(DataDir);
            File.AppendAllText(System.IO.Path.Combine(DataDir, "exclusions.txt"), path + "\r\n", Encoding.UTF8);
            LoadExclusions();
        }

        public static void WriteLog(string line)
        {
            try
            {
                lock (logGate)
                {
                    Directory.CreateDirectory(DataDir);
                    string f = System.IO.Path.Combine(DataDir, "log.txt");
                    FileInfo fi = new FileInfo(f);
                    if (fi.Exists && fi.Length > 5 * 1024 * 1024)
                    {
                        string o = System.IO.Path.Combine(DataDir, "log.old.txt");
                        if (File.Exists(o)) File.Delete(o);
                        File.Move(f, o);
                    }
                    File.AppendAllText(f, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + line + "\r\n", Encoding.UTF8);
                }
            }
            catch { }
        }

        public static bool AskAdmin = true;

        static string SettingsFile { get { return System.IO.Path.Combine(DataDir, "settings.txt"); } }

        public static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        public static void LoadAskAdmin()
        {
            try { if (File.Exists(SettingsFile)) AskAdmin = !File.ReadAllText(SettingsFile).Contains("askadmin=0"); }
            catch { }
        }

        public static void SetAskAdmin(bool v)
        {
            AskAdmin = v;
            try
            {
                Directory.CreateDirectory(DataDir);
                List<string> keep = new List<string>();
                if (File.Exists(SettingsFile))
                    foreach (string l in File.ReadAllLines(SettingsFile))
                        if (l.Trim().Length > 0 && !l.StartsWith("askadmin=")) keep.Add(l);
                keep.Add("askadmin=" + (v ? "1" : "0"));
                File.WriteAllText(SettingsFile, string.Join("\r\n", keep.ToArray()));
            }
            catch { }
        }

        // UACの確認を出して、管理者権限で自分自身を起動し直す。キャンセル時はfalse
        public static bool Elevate(string args)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath, args);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                return true;
            }
            catch (System.ComponentModel.Win32Exception) { return false; }
            catch { return false; }
        }

        // ---------- 自動起動 ----------
        public static bool AutostartOn = true;
        public static string TaskPath = "";
        public const string TaskName = "MiniGuard";
        const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

        public static string ReadSetting(string key, string def)
        {
            try
            {
                if (!File.Exists(SettingsFile)) return def;
                foreach (string l in File.ReadAllLines(SettingsFile))
                {
                    int i = l.IndexOf('=');
                    if (i > 0 && l.Substring(0, i).Trim() == key) return l.Substring(i + 1).Trim();
                }
            }
            catch { }
            return def;
        }

        public static void SetSetting(string key, string value)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                List<string> keep = new List<string>();
                if (File.Exists(SettingsFile))
                    foreach (string l in File.ReadAllLines(SettingsFile))
                        if (l.Trim().Length > 0 && !l.StartsWith(key + "=")) keep.Add(l);
                keep.Add(key + "=" + value);
                File.WriteAllText(SettingsFile, string.Join("\r\n", keep.ToArray()));
            }
            catch { }
        }

        public static void LoadAutostartSettings()
        {
            AutostartOn = ReadSetting("autostart", "1") != "0";
            TaskPath = ReadSetting("taskpath", "");
        }

        static int RunHidden(string exe, string args, out string output)
        {
            output = "";
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process pr = Process.Start(psi))
            {
                output = pr.StandardOutput.ReadToEnd();
                pr.WaitForExit(15000);
                return pr.HasExited ? pr.ExitCode : -1;
            }
        }

        static string RunValue(string exe) { return "\"" + exe + "\" /background"; }

        static bool RunValueMatches(string exe)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath))
                    return k != null && string.Equals(k.GetValue("MiniGuard") as string, RunValue(exe), StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        static void SetRunValue(string exe)
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath, true))
                if (k != null) k.SetValue("MiniGuard", RunValue(exe));
        }

        static void RemoveRunValue()
        {
            try { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath, true)) if (k != null) k.DeleteValue("MiniGuard", false); }
            catch { }
        }

        // ログオン時に、管理者権限(UACなし)で起動するタスクのXML
        static string BuildTaskXml(string exe, string user)
        {
            string u = System.Security.SecurityElement.Escape(user);
            string e = System.Security.SecurityElement.Escape(exe);
            string d = System.Security.SecurityElement.Escape(System.IO.Path.GetDirectoryName(exe));
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
            sb.AppendLine("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">");
            sb.AppendLine("  <RegistrationInfo><Description>MiniGuard auto start</Description></RegistrationInfo>");
            sb.AppendLine("  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + u + "</UserId><Delay>PT10S</Delay></LogonTrigger></Triggers>");
            sb.AppendLine("  <Principals><Principal id=\"Author\"><UserId>" + u + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>");
            sb.AppendLine("  <Settings>");
            sb.AppendLine("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
            sb.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
            sb.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
            sb.AppendLine("    <AllowHardTerminate>true</AllowHardTerminate>");
            sb.AppendLine("    <StartWhenAvailable>true</StartWhenAvailable>");
            sb.AppendLine("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>");
            sb.AppendLine("    <AllowStartOnDemand>true</AllowStartOnDemand>");
            sb.AppendLine("    <Enabled>true</Enabled>");
            sb.AppendLine("    <Hidden>false</Hidden>");
            sb.AppendLine("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
            sb.AppendLine("    <Priority>7</Priority>");
            sb.AppendLine("  </Settings>");
            sb.AppendLine("  <Actions Context=\"Author\"><Exec><Command>" + e + "</Command><Arguments>/background</Arguments><WorkingDirectory>" + d + "</WorkingDirectory></Exec></Actions>");
            sb.AppendLine("</Task>");
            return sb.ToString();
        }

        static bool CreateTask(string exe)
        {
            try
            {
                string tmp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "miniguard_task_" + Guid.NewGuid().ToString("N") + ".xml");
                File.WriteAllText(tmp, BuildTaskXml(exe, WindowsIdentity.GetCurrent().Name), Encoding.Unicode);
                string o;
                int rc = RunHidden("schtasks.exe", "/Create /TN \"" + TaskName + "\" /XML \"" + tmp + "\" /F", out o);
                try { File.Delete(tmp); } catch { }
                return rc == 0;
            }
            catch { return false; }
        }

        public static bool DeleteTask()
        {
            try { string o; return RunHidden("schtasks.exe", "/Delete /TN \"" + TaskName + "\" /F", out o) == 0; }
            catch { return false; }
        }

        // 起動のたびに呼ぶ。管理者なら「管理者権限タスク」、通常権限ならRunキーで登録する
        public static string EnsureAutostart()
        {
            if (!AutostartOn) return null;
            string exe = Application.ExecutablePath;
            if (IsAdmin())
            {
                if (TaskPath == exe) { RemoveRunValue(); return null; }
                if (CreateTask(exe))
                {
                    TaskPath = exe;
                    SetSetting("taskpath", exe);
                    RemoveRunValue();
                    return "自動起動を登録しました(管理者権限・UACの確認なし)";
                }
            }
            if (TaskPath == exe) { RemoveRunValue(); return null; } // 管理者権限のタスクが登録済み
            if (!RunValueMatches(exe))
            {
                try { SetRunValue(exe); return "自動起動を登録しました(通常権限)"; }
                catch (Exception ex) { return "自動起動の登録に失敗: " + ex.Message; }
            }
            return null;
        }

        public static string ApplyAutostart(bool on)
        {
            if (on)
            {
                AutostartOn = true;
                SetSetting("autostart", "1");
                string r = EnsureAutostart();
                return r ?? "自動起動: ON";
            }
            if (TaskPath.Length > 0)
            {
                if (IsAdmin()) DeleteTask();
                else if (!Elevate("/removetask")) return "管理者権限の自動起動の解除がキャンセルされたため、自動起動はONのままです";
                TaskPath = "";
                SetSetting("taskpath", "");
            }
            RemoveRunValue();
            AutostartOn = false;
            SetSetting("autostart", "0");
            return "自動起動: OFF";
        }

        public static int SignatureCount { get { return sigs.Count; } }

        static readonly Regex HashRx = new Regex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])");

        public static void Init()
        {
            Directory.CreateDirectory(QuarantineDir);
            Dictionary<string, string> nd = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            nd["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] = "EICAR-Test-File";
            string f = System.IO.Path.Combine(AppDir, "signatures.txt");
            if (File.Exists(f))
            {
                foreach (string line in File.ReadAllLines(f))
                {
                    string l = line.Trim();
                    if (l.Length == 0 || l.StartsWith("#")) continue;
                    int i = l.IndexOf(',');
                    if (i != 64) continue;
                    nd[l.Substring(0, 64)] = l.Substring(65).Trim();
                }
            }
            try
            {
                foreach (string hf in Directory.GetFiles(DataDir, "hash*.txt"))
                {
                    foreach (string line in File.ReadLines(hf))
                    {
                        if (line.Length < 64 || line[0] == '#') continue;
                        Match m = HashRx.Match(line);
                        if (m.Success && !nd.ContainsKey(m.Value)) nd[m.Value] = "Feed.Malware";
                    }
                }
            }
            catch { }
            int old = sigs.Count;
            sigs = nd;
            if (old != nd.Count) cache.Clear();
        }

        public static string UpdateHashFeeds()
        {
            string ff = System.IO.Path.Combine(AppDir, "hashfeeds.txt");
            if (!File.Exists(ff)) return "hashfeeds.txt が見つかりません";
            try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; } catch { }
            int ok = 0, ng = 0, i = 0;
            foreach (string raw in File.ReadAllLines(ff))
            {
                string url = raw.Trim();
                if (url.Length == 0 || url[0] == '#' || !url.StartsWith("http")) continue;
                try
                {
                    HttpWebRequest rq = (HttpWebRequest)WebRequest.Create(url);
                    rq.Timeout = 30000;
                    rq.UserAgent = "MiniGuard/1.0";
                    byte[] data;
                    using (WebResponse rs = rq.GetResponse())
                    using (Stream st = rs.GetResponseStream())
                    using (MemoryStream ms = new MemoryStream())
                    {
                        byte[] buf = new byte[81920];
                        int r;
                        while ((r = st.Read(buf, 0, buf.Length)) > 0)
                        {
                            ms.Write(buf, 0, r);
                            if (ms.Length > 100000000) throw new Exception("too large");
                        }
                        data = ms.ToArray();
                    }
                    string text;
                    if (data.Length > 2 && data[0] == 'P' && data[1] == 'K')
                    {
                        using (ZipArchive za = new ZipArchive(new MemoryStream(data)))
                        using (StreamReader sr = new StreamReader(za.Entries[0].Open()))
                            text = sr.ReadToEnd();
                    }
                    else text = Encoding.UTF8.GetString(data);
                    Directory.CreateDirectory(DataDir);
                    File.WriteAllText(System.IO.Path.Combine(DataDir, "hash" + i + ".txt"), text);
                    ok++;
                }
                catch { ng++; }
                i++;
            }
            Init();
            return "ハッシュDB更新: 成功 " + ok + " / 失敗 " + ng + " (シグネチャ " + sigs.Count + " 件)";
        }

        public static bool HashFeedIsStale()
        {
            try
            {
                string f = System.IO.Path.Combine(DataDir, "hash0.txt");
                return !File.Exists(f) || (DateTime.UtcNow - File.GetLastWriteTimeUtc(f)).TotalHours > 6;
            }
            catch { return true; }
        }

        static string ExtractPath(string cmd)
        {
            cmd = Environment.ExpandEnvironmentVariables(cmd.Trim());
            if (cmd.StartsWith("\""))
            {
                int e = cmd.IndexOf('"', 1);
                return e > 1 ? cmd.Substring(1, e - 1) : null;
            }
            Match m = Regex.Match(cmd, @"^(.+?\.(exe|dll|bat|cmd|vbs|js|ps1|scr|com))", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value : null;
        }

        public static List<string> GetStartupFiles()
        {
            List<string> r = new List<string>();
            string[] keys = {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
            };
            foreach (RegistryKey root in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                foreach (string k in keys)
                {
                    try
                    {
                        using (RegistryKey rk = root.OpenSubKey(k))
                        {
                            if (rk == null) continue;
                            foreach (string v in rk.GetValueNames())
                            {
                                object o = rk.GetValue(v);
                                if (o == null) continue;
                                string p = ExtractPath(o.ToString());
                                if (p != null && File.Exists(p) && !r.Contains(p)) r.Add(p);
                            }
                        }
                    }
                    catch { }
                }
            }
            return r;
        }

        public static List<string> GetProcessFiles()
        {
            List<string> r = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Process p in Process.GetProcesses())
            {
                try { string f = p.MainModule.FileName; if (seen.Add(f)) r.Add(f); }
                catch { }
                finally { p.Dispose(); }
            }
            return r;
        }

        public static void InitAll() { Init(); LoadExclusions(); LoadAutostartSettings(); LoadCache(); }

        public static bool IsInQuarantine(string path)
        {
            return path.StartsWith(QuarantineDir, StringComparison.OrdinalIgnoreCase);
        }

        public static Detection ScanFile(string path)
        {
            try
            {
                if (IsInQuarantine(path)) return null;
                if (IsExcluded(path)) return null;
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists || fi.Length == 0) return null;
                if (FastMode && SkipExt.Contains(fi.Extension)) return null;
                long limit = FastMode ? 64L * 1024 * 1024 : MaxSize;
                if (fi.Length > limit) return null;

                string stamp = fi.LastWriteTimeUtc.Ticks + "|" + fi.Length;
                string cached;
                if (cache.TryGetValue(path, out cached) && cached == stamp) return null;

                string hash;
                byte[] head;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 262144))
                using (SHA256 sha = SHA256.Create())
                {
                    int n = (int)Math.Min(fi.Length, 1024 * 1024);
                    head = new byte[n];
                    byte[] buf = new byte[262144];
                    long total = 0;
                    int r;
                    while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        sha.TransformBlock(buf, 0, r, null, 0);
                        if (total < n)
                        {
                            int c = (int)Math.Min(r, n - total);
                            Buffer.BlockCopy(buf, 0, head, (int)total, c);
                        }
                        total += r;
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    hash = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                    if (total < n) Array.Resize(ref head, (int)total);
                }

                string name;
                if (sigs.TryGetValue(hash, out name))
                    return new Detection { Path = path, Name = name, Kind = "マルウェア" };

                if (fi.Length <= 128 && Encoding.ASCII.GetString(head).Contains(EicarText))
                    return new Detection { Path = path, Name = "EICAR-Test-File", Kind = "マルウェア" };

                string fname = fi.Name;
                string ext = fi.Extension;
                bool isPE = head.Length > 2 && head[0] == 'M' && head[1] == 'Z';

                if (DoubleExt.IsMatch(fname))
                    return new Detection { Path = path, Name = "Heur.DoubleExtension", Kind = "疑わしい" };

                if (isPE)
                {
                    string low = path.ToLowerInvariant();
                    bool risky = low.Contains("\\temp\\") || low.Contains("\\appdata\\roaming\\");
                    if (risky && Entropy(head) > 7.4)
                        return new Detection { Path = path, Name = "Heur.PackedExecutable", Kind = "疑わしい" };
                }

                if (ScriptExt.Contains(ext))
                {
                    string t = Encoding.UTF8.GetString(head).ToLowerInvariant();
                    int score = 0;
                    if (t.Contains("-enc ") || t.Contains("-encodedcommand")) score++;
                    if (t.Contains("frombase64string")) score++;
                    if (t.Contains("invoke-expression") || Regex.IsMatch(t, @"\biex\b")) score++;
                    if (t.Contains("downloadstring") || t.Contains("downloadfile")) score++;
                    if (t.Contains("-windowstyle hidden") || t.Contains("-w hidden")) score++;
                    if (t.Contains("wscript.shell") && t.Contains("powershell")) score++;
                    if (score >= 3)
                        return new Detection { Path = path, Name = "Heur.SuspiciousScript", Kind = "疑わしい" };
                }

                if (fname.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
                {
                    string t = Encoding.ASCII.GetString(head).ToLowerInvariant();
                    if (t.Contains("shellexecute") || t.Contains("open="))
                        return new Detection { Path = path, Name = "Heur.Autorun", Kind = "疑わしい" };
                }

                if (ext.Equals(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    Detection zd = ScanZip(path);
                    if (zd != null) return zd;
                }

                cache[path] = stamp;
            }
            catch { }
            return null;
        }

        static Detection ScanZip(string path)
        {
            try
            {
                using (ZipArchive za = ZipFile.OpenRead(path))
                {
                    long budget = 500L * 1024 * 1024;
                    int count = 0;
                    foreach (ZipArchiveEntry e in za.Entries)
                    {
                        if (++count > 5000) break;
                        if (e.Length == 0 || e.Length > 50L * 1024 * 1024) continue;
                        budget -= e.Length;
                        if (budget < 0) break;
                        try
                        {
                            string hash;
                            byte[] first = new byte[128];
                            int fl = 0;
                            long total = 0;
                            using (Stream st = e.Open())
                            using (SHA256 sha = SHA256.Create())
                            {
                                byte[] buf = new byte[81920];
                                int r;
                                while ((r = st.Read(buf, 0, buf.Length)) > 0)
                                {
                                    sha.TransformBlock(buf, 0, r, null, 0);
                                    if (fl < 128) { int c = Math.Min(r, 128 - fl); Buffer.BlockCopy(buf, 0, first, fl, c); fl += c; }
                                    total += r;
                                }
                                sha.TransformFinalBlock(new byte[0], 0, 0);
                                hash = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                            }
                            string name;
                            if (sigs.TryGetValue(hash, out name))
                                return new Detection { Path = path, Name = name + " [" + e.FullName + "]", Kind = "マルウェア" };
                            if (total <= 128 && Encoding.ASCII.GetString(first, 0, fl).Contains(EicarText))
                                return new Detection { Path = path, Name = "EICAR-Test-File [" + e.FullName + "]", Kind = "マルウェア" };
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return null;
        }

        static double Entropy(byte[] data)
        {
            long[] c = new long[256];
            foreach (byte b in data) c[b]++;
            double e = 0;
            foreach (long x in c)
            {
                if (x == 0) continue;
                double p = (double)x / data.Length;
                e -= p * Math.Log(p, 2);
            }
            return e;
        }

        // ---- 隔離 ----
        public static void Quarantine(Detection d)
        {
            Directory.CreateDirectory(QuarantineDir);
            string id = Guid.NewGuid().ToString("N");
            string dest = System.IO.Path.Combine(QuarantineDir, id + ".vq");
            byte[] buf = new byte[81920];
            using (FileStream src = new FileStream(d.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (FileStream dst = new FileStream(dest, FileMode.Create, FileAccess.Write))
            {
                int r;
                while ((r = src.Read(buf, 0, buf.Length)) > 0)
                {
                    for (int i = 0; i < r; i++) buf[i] ^= 0x5A; // 誤実行防止の簡易エンコード
                    dst.Write(buf, 0, r);
                }
            }
            File.WriteAllLines(System.IO.Path.Combine(QuarantineDir, id + ".meta"),
                new string[] { d.Path, d.Name, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") }, Encoding.UTF8);
            File.SetAttributes(d.Path, FileAttributes.Normal);
            File.Delete(d.Path);
        }

        public class QItem { public string Id, OrigPath, Name, Date; }

        public static List<QItem> ListQuarantine()
        {
            List<QItem> list = new List<QItem>();
            if (!Directory.Exists(QuarantineDir)) return list;
            foreach (string m in Directory.GetFiles(QuarantineDir, "*.meta"))
            {
                try
                {
                    string[] l = File.ReadAllLines(m, Encoding.UTF8);
                    list.Add(new QItem { Id = System.IO.Path.GetFileNameWithoutExtension(m), OrigPath = l[0], Name = l[1], Date = l[2] });
                }
                catch { }
            }
            return list;
        }

        public static string Restore(QItem q)
        {
            string target = q.OrigPath;
            if (File.Exists(target)) target += ".restored";
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(target));
            byte[] buf = new byte[81920];
            using (FileStream src = new FileStream(System.IO.Path.Combine(QuarantineDir, q.Id + ".vq"), FileMode.Open, FileAccess.Read))
            using (FileStream dst = new FileStream(target, FileMode.Create, FileAccess.Write))
            {
                int r;
                while ((r = src.Read(buf, 0, buf.Length)) > 0)
                {
                    for (int i = 0; i < r; i++) buf[i] ^= 0x5A;
                    dst.Write(buf, 0, r);
                }
            }
            DeleteQuarantined(q);
            return target;
        }

        public static void DeleteQuarantined(QItem q)
        {
            try { File.Delete(System.IO.Path.Combine(QuarantineDir, q.Id + ".vq")); } catch { }
            try { File.Delete(System.IO.Path.Combine(QuarantineDir, q.Id + ".meta")); } catch { }
        }

        // ---- ファイル列挙 ----
        public static void Walk(string dir, Action<string> onFile, Func<bool> cancelled)
        {
            if (cancelled()) return;
            try
            {
                DirectoryInfo di = new DirectoryInfo(dir);
                if ((di.Attributes & FileAttributes.ReparsePoint) != 0) return;
                if (IsInQuarantine(dir)) return;
                if (IsExcluded(dir)) return;
                if (FastMode && dir.IndexOf("\\WinSxS", StringComparison.OrdinalIgnoreCase) >= 0) return;
                foreach (string f in Directory.GetFiles(dir))
                {
                    if (cancelled()) return;
                    onFile(f);
                }
                foreach (string d in Directory.GetDirectories(dir))
                    Walk(d, onFile, cancelled);
            }
            catch { }
        }
    }

    static class NetGuard
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, int reserved);

        static HashSet<uint> ips = new HashSet<uint>();
        static HashSet<uint> resolved = new HashSet<uint>();
        static List<uint[]> cidrs = new List<uint[]>();
        static List<string> domains = new List<string>();
        static readonly object gate = new object();
        static HashSet<string> alerted = new HashSet<string>();
        static HashSet<string> fwBlocked = new HashSet<string>();
        static Thread monitor;
        static DateTime lastResolve = DateTime.MinValue;

        public static volatile bool Enabled;
        public static Action<string> Alert;

        public static readonly string[] Protected = {
            "idle", "system", "svchost", "csrss", "lsass", "services", "wininit", "winlogon", "smss", "explorer",
            "chrome", "msedge", "firefox", "brave", "opera", "iexplore"
        };

        public static int Count { get { lock (gate) { return ips.Count + cidrs.Count + domains.Count; } } }

        static uint Swap(int raw)
        {
            uint r = (uint)raw;
            return ((r & 0xFF) << 24) | ((r & 0xFF00) << 8) | ((r >> 8) & 0xFF00) | (r >> 24);
        }

        static uint ToUint(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        static string ToStr(uint u)
        {
            return ((u >> 24) & 255) + "." + ((u >> 16) & 255) + "." + ((u >> 8) & 255) + "." + (u & 255);
        }

        public static void LoadLists()
        {
            HashSet<uint> nip = new HashSet<uint>();
            List<uint[]> ncidr = new List<uint[]>();
            List<string> ndom = new List<string>();
            List<string> files = new List<string>();
            files.Add(System.IO.Path.Combine(Engine.AppDir, "blocklist.txt"));
            try { files.AddRange(Directory.GetFiles(Engine.DataDir, "feed*.txt")); } catch { }
            foreach (string f in files)
            {
                try
                {
                    if (!File.Exists(f)) continue;
                    foreach (string raw in File.ReadAllLines(f))
                    {
                        string l = raw;
                        int h = l.IndexOf('#');
                        if (h >= 0) l = l.Substring(0, h);
                        l = l.Trim();
                        if (l.Length == 0) continue;
                        if (l.StartsWith("http://") || l.StartsWith("https://"))
                        {
                            Uri u;
                            IPAddress ua;
                            if (Uri.TryCreate(l, UriKind.Absolute, out u) && IPAddress.TryParse(u.Host, out ua)
                                && ua.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) nip.Add(ToUint(ua));
                            continue;
                        }
                        int c = l.IndexOfAny(new char[] { ',', ' ', '\t', ';' });
                        if (c > 0) l = l.Substring(0, c);
                        int sl = l.IndexOf('/');
                        IPAddress a;
                        if (sl > 0)
                        {
                            int bits;
                            if (IPAddress.TryParse(l.Substring(0, sl), out a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                                && int.TryParse(l.Substring(sl + 1), out bits) && bits >= 8 && bits <= 32)
                            {
                                uint mask = bits == 32 ? 0xFFFFFFFF : ~(0xFFFFFFFFu >> bits);
                                ncidr.Add(new uint[] { ToUint(a) & mask, mask });
                            }
                        }
                        else if (IPAddress.TryParse(l, out a))
                        {
                            if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) nip.Add(ToUint(a));
                        }
                        else if (l.IndexOf('.') > 0 && l.Length < 254 && System.Text.RegularExpressions.Regex.IsMatch(l, @"^[a-zA-Z0-9.-]+$"))
                        {
                            ndom.Add(l.ToLowerInvariant());
                        }
                    }
                }
                catch { }
            }
            lock (gate) { ips = nip; cidrs = ncidr; domains = ndom; }
            lastResolve = DateTime.MinValue;
        }

        static void ResolveDomains()
        {
            List<string> list;
            lock (gate) list = new List<string>(domains);
            HashSet<uint> res = new HashSet<uint>();
            int n = 0;
            foreach (string d in list)
            {
                if (++n > 500) break;
                try
                {
                    foreach (IPAddress a in Dns.GetHostAddresses(d))
                        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) res.Add(ToUint(a));
                }
                catch { }
            }
            lock (gate) resolved = res;
            lastResolve = DateTime.Now;
        }

        static bool IsBlocked(uint ip)
        {
            if ((ip >> 24) == 127 || (ip >> 24) == 0) return false;
            lock (gate)
            {
                if (ips.Contains(ip) || resolved.Contains(ip)) return true;
                foreach (uint[] c in cidrs) if ((ip & c[1]) == c[0]) return true;
            }
            return false;
        }

        public static string UpdateFeeds()
        {
            string ff = System.IO.Path.Combine(Engine.AppDir, "feeds.txt");
            if (!File.Exists(ff)) return "feeds.txt が見つかりません";
            try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; } catch { }
            int ok = 0, ng = 0, i = 0;
            foreach (string raw in File.ReadAllLines(ff))
            {
                string url = raw.Trim();
                if (url.Length == 0 || url.StartsWith("#")) continue;
                if (!url.StartsWith("http://") && !url.StartsWith("https://")) continue;
                try
                {
                    HttpWebRequest rq = (HttpWebRequest)WebRequest.Create(url);
                    rq.Timeout = 15000;
                    rq.UserAgent = "MiniGuard/1.0";
                    using (WebResponse rs = rq.GetResponse())
                    using (StreamReader sr = new StreamReader(rs.GetResponseStream()))
                    {
                        string txt = sr.ReadToEnd();
                        if (txt.Length > 20000000) throw new Exception("too large");
                        Directory.CreateDirectory(Engine.DataDir);
                        File.WriteAllText(System.IO.Path.Combine(Engine.DataDir, "feed" + i + ".txt"), txt);
                        ok++;
                    }
                }
                catch { ng++; }
                i++;
            }
            return "フィード更新: 成功 " + ok + " / 失敗 " + ng;
        }

        public static bool FeedIsStale()
        {
            try
            {
                string f = System.IO.Path.Combine(Engine.DataDir, "feed0.txt");
                return !File.Exists(f) || (DateTime.UtcNow - File.GetLastWriteTimeUtc(f)).TotalHours > 6;
            }
            catch { return true; }
        }

        public static void Start()
        {
            if (monitor != null) return;
            monitor = new Thread(Loop);
            monitor.IsBackground = true;
            monitor.Start();
        }

        static void Loop()
        {
            while (true)
            {
                Thread.Sleep(2000);
                if (!Enabled) continue;
                try
                {
                    if ((DateTime.Now - lastResolve).TotalMinutes > 30) ResolveDomains();
                    Check();
                }
                catch { }
            }
        }

        static void Check()
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
            if (size <= 0) return;
            IntPtr buf = Marshal.AllocHGlobal(size + 4096);
            try
            {
                size += 4096;
                if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return;
                int n = Marshal.ReadInt32(buf);
                for (int i = 0; i < n; i++)
                {
                    IntPtr row = IntPtr.Add(buf, 4 + i * 24);
                    int state = Marshal.ReadInt32(row, 0);
                    if (state != 5 && state != 3) continue; // ESTABLISHED / SYN_SENT
                    uint ip = Swap(Marshal.ReadInt32(row, 12));
                    if (!IsBlocked(ip)) continue;
                    int rp = Marshal.ReadInt32(row, 16);
                    int port = ((rp & 0xFF) << 8) | ((rp >> 8) & 0xFF);
                    int pid = Marshal.ReadInt32(row, 20);
                    string key = pid + "|" + ip + "|" + port;
                    if (alerted.Count > 5000) alerted.Clear();
                    if (!alerted.Add(key)) continue;
                    Handle(pid, ToStr(ip), port);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        static void Handle(int pid, string ip, int port)
        {
            string pname = "?";
            string act = "警告のみ";
            try
            {
                Process p = Process.GetProcessById(pid);
                pname = p.ProcessName;
                bool prot = pid <= 4 || pid == Process.GetCurrentProcess().Id
                    || Array.IndexOf(Protected, pname.ToLowerInvariant()) >= 0;
                if (!prot)
                {
                    try { p.Kill(); act = "プロセスを終了"; }
                    catch { act = "終了に失敗"; }
                }
                else act = "保護対象のため警告のみ";
            }
            catch { }

            string fw = "FW未設定(管理者権限なし)";
            if (IsAdmin())
            {
                if (fwBlocked.Contains(ip)) fw = "FW遮断済み";
                else
                {
                    try
                    {
                        ProcessStartInfo psi = new ProcessStartInfo("netsh",
                            "advfirewall firewall add rule name=\"MiniGuard block " + ip + "\" dir=out action=block remoteip=" + ip);
                        psi.CreateNoWindow = true;
                        psi.UseShellExecute = false;
                        using (Process np = Process.Start(psi)) { np.WaitForExit(5000); }
                        fwBlocked.Add(ip);
                        fw = "FWで送信遮断";
                    }
                    catch { fw = "FW設定に失敗"; }
                }
            }
            Action<string> a = Alert;
            if (a != null) a("危険な通信を検知: " + ip + ":" + port + " ← " + pname + " (PID " + pid + ") / " + act + " / " + fw);
        }
    }

    static class ProcGuard
    {
        public static volatile bool Enabled;
        public static Action<string> Alert;
        public static Action<Detection> OnSuspicious;
        static Thread th;
        static HashSet<string> known = new HashSet<string>();
        static bool baseline = true;

        public static void Start()
        {
            if (th != null) return;
            th = new Thread(Loop);
            th.IsBackground = true;
            th.Start();
        }

        static void Say(string m) { Action<string> a = Alert; if (a != null) a(m); }

        static void Loop()
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            int self = Process.GetCurrentProcess().Id;
            while (true)
            {
                Thread.Sleep(1500);
                if (!Enabled) { baseline = true; continue; }
                try
                {
                    HashSet<string> cur = new HashSet<string>();
                    foreach (Process p in Process.GetProcesses())
                    {
                        try
                        {
                            string key = p.Id + "|" + p.StartTime.Ticks;
                            cur.Add(key);
                            if (baseline || known.Contains(key)) continue;
                            if (p.Id <= 4 || p.Id == self) continue;
                            string file = p.MainModule.FileName;
                            if (file.StartsWith(win, StringComparison.OrdinalIgnoreCase)) continue;
                            Detection d = Engine.ScanFile(file);
                            if (d == null) continue;
                            if (d.Kind == "マルウェア")
                            {
                                try { p.Kill(); } catch { }
                                Thread.Sleep(300);
                                string r = "隔離しました";
                                try { Engine.Quarantine(d); } catch { r = "隔離に失敗"; }
                                Say("起動をブロック: " + d.Name + " (" + file + ") / プロセス終了 / " + r);
                            }
                            else
                            {
                                Say("疑わしいプロセスが起動: " + d.Name + " (" + file + ")");
                                Action<Detection> cb = OnSuspicious;
                                if (cb != null) cb(d);
                            }
                        }
                        catch { }
                        finally { p.Dispose(); }
                    }
                    known = cur;
                    baseline = false;
                }
                catch { }
            }
        }
    }

    static class RansomGuard
    {
        public static volatile bool Enabled;
        public static Action<string> Alert;
        const string CanaryName = "!MiniGuard-canary.docx";
        const string CanaryText = "MiniGuard canary file. Do not modify or delete.";
        static readonly object g = new object();
        static List<DateTime> renames = new List<DateTime>();
        static DateTime lastAlert = DateTime.MinValue;
        static DateTime quietUntil = DateTime.MinValue;
        static readonly string[] BenignExt = { ".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".bak", ".lnk" };

        static IEnumerable<string> Dirs()
        {
            yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            yield return Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
            yield return Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
        }

        public static void EnsureCanaries()
        {
            quietUntil = DateTime.Now.AddSeconds(4);
            foreach (string d in Dirs())
            {
                try
                {
                    if (string.IsNullOrEmpty(d) || !Directory.Exists(d)) continue;
                    string f = System.IO.Path.Combine(d, CanaryName);
                    if (File.Exists(f)) continue;
                    File.WriteAllText(f, CanaryText);
                    File.SetAttributes(f, FileAttributes.Hidden);
                }
                catch { }
            }
        }

        public static bool IsCanary(string path)
        {
            return System.IO.Path.GetFileName(path).Equals(CanaryName, StringComparison.OrdinalIgnoreCase);
        }

        public static void CanaryEvent(string path)
        {
            if (!Enabled || DateTime.Now < quietUntil) return;
            try
            {
                if (!File.Exists(path) || File.ReadAllText(path) != CanaryText) Trigger("保護用ファイルが書き換えられました: " + path);
            }
            catch { }
        }

        public static void OnDelete(string path)
        {
            if (!Enabled || DateTime.Now < quietUntil) return;
            if (IsCanary(path)) Trigger("保護用ファイルが削除されました: " + path);
        }

        public static void OnRename(string oldPath, string newPath)
        {
            if (!Enabled || DateTime.Now < quietUntil) return;
            if (IsCanary(oldPath)) { Trigger("保護用ファイルが改名されました: " + oldPath); return; }
            string lo = newPath.ToLowerInvariant();
            if (lo.Contains("\\temp\\") || lo.Contains("\\appdata\\local\\")) return;
            string e1 = System.IO.Path.GetExtension(oldPath).ToLowerInvariant();
            string e2 = System.IO.Path.GetExtension(newPath).ToLowerInvariant();
            if (e1 == e2 || Array.IndexOf(BenignExt, e1) >= 0 || Array.IndexOf(BenignExt, e2) >= 0) return;
            bool fire = false;
            lock (g)
            {
                DateTime now = DateTime.Now;
                renames.Add(now);
                renames.RemoveAll(delegate(DateTime t) { return (now - t).TotalSeconds > 10; });
                if (renames.Count >= 25) { fire = true; renames.Clear(); }
            }
            if (fire) Trigger("短時間に大量のファイルの拡張子が変更されました");
        }

        static void Trigger(string reason)
        {
            lock (g)
            {
                if ((DateTime.Now - lastAlert).TotalSeconds < 60) return;
                lastAlert = DateTime.Now;
            }
            // 直近3分以内にTemp/AppData/Downloadsから起動したプロセスを停止
            List<string> killed = new List<string>();
            int self = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.Id == self) continue;
                    if (Array.IndexOf(NetGuard.Protected, p.ProcessName.ToLowerInvariant()) >= 0) continue;
                    if ((DateTime.Now - p.StartTime).TotalMinutes > 3) continue;
                    string f = p.MainModule.FileName.ToLowerInvariant();
                    if (f.Contains("\\temp\\") || f.Contains("\\appdata\\") || f.Contains("\\downloads\\"))
                    {
                        p.Kill();
                        killed.Add(p.ProcessName + "(PID " + p.Id + ")");
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
            Action<string> a = Alert;
            if (a != null)
                a("ランサムウェアの疑い: " + reason + " / 停止したプロセス: " + (killed.Count == 0 ? "なし" : string.Join(", ", killed.ToArray())));
        }
    }

    // ネットワーク異常の検知と自動対処
    static class NetWatch
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, int reserved);

        public static volatile bool Enabled;
        public static Action<string> Alert;
        static Thread th;

        class Row { public int State, Pid, LPort, RPort; public uint LAddr, RAddr; }
        class Ev { public DateTime T; public uint Ip; public int Port; }

        static readonly int[] BadPorts = { 4444, 5555, 6666, 1337, 31337, 12345, 6667, 6668, 6669, 9050 };
        static readonly string[] FanoutExempt = {
            "chrome", "msedge", "firefox", "brave", "opera", "iexplore", "vivaldi",
            "qbittorrent", "utorrent", "bittorrent", "transmission-qt", "deluge", "vuze", "steam", "steamwebhelper"
        };

        static HashSet<string> prevEndpoints = new HashSet<string>();
        static Dictionary<int, List<Ev>> evs = new Dictionary<int, List<Ev>>();
        static Dictionary<int, DateTime> cooldown = new Dictionary<int, DateTime>();
        static HashSet<string> alertedKeys = new HashSet<string>();
        static HashSet<string> fwPrograms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 設定のベースライン
        static Dictionary<string, string> nicDns = null;
        static string proxyBase = null, proxyLast = null;
        static object pEnable, pServer, pPac;
        static string hostsBase = null, hostsLast = null;
        static Dictionary<string, string> gwMac = new Dictionary<string, string>();
        static long lastBytes = -1;
        static DateTime lastBytesT, lastSpike = DateTime.MinValue;
        static int highCount;
        const string InetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        static void Say(string m) { Action<string> a = Alert; if (a != null) a(m); }

        public static void Start()
        {
            if (th != null) return;
            th = new Thread(Loop);
            th.IsBackground = true;
            th.Start();
        }

        static void Loop()
        {
            int tick = 0;
            while (true)
            {
                Thread.Sleep(1000);
                if (!Enabled) continue;
                tick++;
                try { CheckTcp(); } catch { }
                if (tick % 2 == 0) { try { CheckTraffic(); } catch { } }
                if (tick % 10 == 0) { try { CheckSettings(); } catch { } }
                if (tick % 15 == 0) { try { CheckArp(); } catch { } }
            }
        }

        // ---------- ユーティリティ ----------
        static uint Swap(int raw)
        {
            uint r = (uint)raw;
            return ((r & 0xFF) << 24) | ((r & 0xFF00) << 8) | ((r >> 8) & 0xFF00) | (r >> 24);
        }
        static int Port(int raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }
        static string IpStr(uint u) { return ((u >> 24) & 255) + "." + ((u >> 16) & 255) + "." + ((u >> 8) & 255) + "." + (u & 255); }

        static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        static int RunHidden(string exe, string args, out string output)
        {
            output = "";
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            using (Process pr = Process.Start(psi))
            {
                output = pr.StandardOutput.ReadToEnd();
                pr.WaitForExit(8000);
                return pr.HasExited ? pr.ExitCode : -1;
            }
        }

        static bool RiskyPath(string path)
        {
            if (path == null) return false;
            string l = path.ToLowerInvariant();
            return l.Contains("\\temp\\") || l.Contains("\\appdata\\") || l.Contains("\\downloads\\") || l.Contains("\\users\\public\\");
        }

        static void ProcInfo(int pid, out string name, out string path)
        {
            name = "?"; path = null;
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    name = p.ProcessName;
                    try { path = p.MainModule.FileName; } catch { }
                }
            }
            catch { }
        }

        static bool IsProtected(int pid, string name)
        {
            return pid <= 4 || pid == Process.GetCurrentProcess().Id
                || Array.IndexOf(NetGuard.Protected, (name ?? "").ToLowerInvariant()) >= 0;
        }

        static string FwBlockProgram(string path)
        {
            if (path == null) return "";
            if (!IsAdmin()) return "FW未設定(管理者権限なし)";
            if (fwPrograms.Contains(path)) return "FW遮断済み";
            try
            {
                string o;
                RunHidden("netsh", "advfirewall firewall add rule name=\"MiniGuard block " + System.IO.Path.GetFileName(path) + "\" dir=out action=block program=\"" + path + "\"", out o);
                RunHidden("netsh", "advfirewall firewall add rule name=\"MiniGuard block in " + System.IO.Path.GetFileName(path) + "\" dir=in action=block program=\"" + path + "\"", out o);
                fwPrograms.Add(path);
                return "FWで通信遮断";
            }
            catch { return "FW設定に失敗"; }
        }

        // プロセスを止め、(管理者なら)プログラムの通信をファイアウォールで遮断
        static string Respond(int pid, string name, string path, bool allowKill)
        {
            string act = "警告のみ";
            if (IsProtected(pid, name)) act = "保護対象のため警告のみ";
            else if (allowKill)
            {
                try { using (Process p = Process.GetProcessById(pid)) p.Kill(); act = "プロセスを終了"; }
                catch { act = "終了に失敗"; }
            }
            string fw = act == "プロセスを終了" ? FwBlockProgram(path) : "";
            return act + (fw.Length > 0 ? " / " + fw : "");
        }

        static List<Row> ReadRows()
        {
            List<Row> rows = new List<Row>();
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
            if (size <= 0) return rows;
            size += 4096;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return rows;
                int n = Marshal.ReadInt32(buf);
                for (int i = 0; i < n; i++)
                {
                    IntPtr r = IntPtr.Add(buf, 4 + i * 24);
                    Row row = new Row();
                    row.State = Marshal.ReadInt32(r, 0);
                    row.LAddr = Swap(Marshal.ReadInt32(r, 4));
                    row.LPort = Port(Marshal.ReadInt32(r, 8));
                    row.RAddr = Swap(Marshal.ReadInt32(r, 12));
                    row.RPort = Port(Marshal.ReadInt32(r, 16));
                    row.Pid = Marshal.ReadInt32(r, 20);
                    rows.Add(row);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
            return rows;
        }

        // ---------- TCP: ポートスキャン/大量接続・不審ポート・不審な待受 ----------
        static void CheckTcp()
        {
            DateTime now = DateTime.Now;
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            List<Row> rows = ReadRows();
            HashSet<string> cur = new HashSet<string>();
            foreach (Row r in rows)
            {
                if (r.Pid <= 4) continue;
                if (r.State == 3 || r.State == 5)
                {
                    if ((r.RAddr >> 24) == 127 || r.RAddr == 0) continue;
                    string key = r.Pid + "|" + r.RAddr + "|" + r.RPort;
                    cur.Add(key);
                    if (!prevEndpoints.Contains(key))
                    {
                        List<Ev> l;
                        if (!evs.TryGetValue(r.Pid, out l)) { l = new List<Ev>(); evs[r.Pid] = l; }
                        l.Add(new Ev { T = now, Ip = r.RAddr, Port = r.RPort });
                    }
                    if (Array.IndexOf(BadPorts, r.RPort) >= 0)
                    {
                        string ak = "bp|" + key;
                        if (alertedKeys.Add(ak))
                        {
                            string name, path;
                            ProcInfo(r.Pid, out name, out path);
                            if (Array.IndexOf(FanoutExempt, name.ToLowerInvariant()) >= 0) continue;
                            bool hit = RiskyPath(path) || (path != null && !path.StartsWith(win, StringComparison.OrdinalIgnoreCase) && Engine.ScanFile(path) != null);
                            string res = Respond(r.Pid, name, path, hit);
                            Say((hit ? "" : "注意: ") + "不審なポートへの接続: " + name + " (PID " + r.Pid + ") → " + IpStr(r.RAddr) + ":" + r.RPort + " / " + res);
                        }
                    }
                }
                else if (r.State == 2 && (r.LAddr >> 24) != 127)
                {
                    string ak = "ls|" + r.Pid + "|" + r.LPort;
                    if (alertedKeys.Contains(ak)) continue;
                    string name, path;
                    ProcInfo(r.Pid, out name, out path);
                    if (IsProtected(r.Pid, name) || path == null || path.StartsWith(win, StringComparison.OrdinalIgnoreCase)) { alertedKeys.Add(ak); continue; }
                    bool bad = Array.IndexOf(BadPorts, r.LPort) >= 0;
                    bool flagged = bad || Engine.ScanFile(path) != null;
                    alertedKeys.Add(ak);
                    if (!flagged) continue;
                    string res = Respond(r.Pid, name, path, true);
                    Say("不審な待ち受けポートを検知: " + name + " (PID " + r.Pid + ") がポート " + r.LPort + " を開いています / " + res);
                }
            }
            prevEndpoints = cur;
            if (alertedKeys.Count > 5000) alertedKeys.Clear();

            // 10秒の窓での新規宛先数を評価
            foreach (int pid in new List<int>(evs.Keys))
            {
                List<Ev> l = evs[pid];
                l.RemoveAll(delegate(Ev e) { return (now - e.T).TotalSeconds > 10; });
                if (l.Count == 0) { evs.Remove(pid); continue; }
                DateTime cd;
                if (cooldown.TryGetValue(pid, out cd) && (now - cd).TotalSeconds < 60) continue;
                Dictionary<uint, int> byIp = new Dictionary<uint, int>();
                int maxPorts = 0;
                foreach (Ev e in l)
                {
                    int c;
                    byIp.TryGetValue(e.Ip, out c);
                    byIp[e.Ip] = ++c;
                    if (c > maxPorts) maxPorts = c;
                }
                if (l.Count < 120 && maxPorts < 25) continue;
                string name, path;
                ProcInfo(pid, out name, out path);
                if (Array.IndexOf(FanoutExempt, name.ToLowerInvariant()) >= 0) { l.Clear(); continue; }
                cooldown[pid] = now;
                string kind = maxPorts >= 25 ? "ポートスキャンの疑い" : "大量接続の疑い";
                string res = Respond(pid, name, path, true);
                Say("異常な通信を検知(" + kind + "): " + name + " (PID " + pid + ") が10秒間に " + l.Count + " 件の宛先へ接続 / " + res);
                l.Clear();
            }
        }

        // ---------- 送信量の急増 ----------
        static long SumSent()
        {
            long t = 0;
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback || n.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                try { t += n.GetIPv4Statistics().BytesSent; } catch { }
            }
            return t;
        }

        static void CheckTraffic()
        {
            long b = SumSent();
            DateTime now = DateTime.Now;
            if (lastBytes >= 0 && b >= lastBytes)
            {
                double sec = (now - lastBytesT).TotalSeconds;
                if (sec > 0)
                {
                    double rate = (b - lastBytes) / sec; // bytes/sec
                    if (rate > 30e6) highCount++; else highCount = 0;
                    if (highCount >= 4 && (now - lastSpike).TotalMinutes > 10)
                    {
                        lastSpike = now;
                        highCount = 0;
                        Say("注意: 送信量が異常に多い状態が続いています (" + (rate / 1e6).ToString("F0") + " MB/s)。情報漏えいの可能性があります。");
                    }
                }
            }
            lastBytes = b;
            lastBytesT = now;
        }

        // ---------- DNS / プロキシ / hosts の改ざん ----------
        static Dictionary<string, string> DnsSnap()
        {
            Dictionary<string, string> d = new Dictionary<string, string>();
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                List<string> l = new List<string>();
                foreach (IPAddress a in n.GetIPProperties().DnsAddresses)
                    if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) l.Add(a.ToString());
                l.Sort();
                d[n.Id] = n.Name + ": " + string.Join(", ", l.ToArray());
            }
            return d;
        }

        static string HostsPath { get { return System.IO.Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts"); } }

        static string ReadHosts()
        {
            try { return File.ReadAllText(HostsPath); } catch { return null; }
        }

        static string ProxyState()
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(InetKey))
            {
                if (k == null) return "";
                return "enable=" + k.GetValue("ProxyEnable") + ";server=" + k.GetValue("ProxyServer") + ";pac=" + k.GetValue("AutoConfigURL");
            }
        }

        static void CheckSettings()
        {
            // DNS
            Dictionary<string, string> dns = DnsSnap();
            if (nicDns == null) nicDns = dns;
            else
            {
                foreach (KeyValuePair<string, string> kv in dns)
                {
                    string old;
                    if (nicDns.TryGetValue(kv.Key, out old) && old != kv.Value)
                        Say("注意: DNSサーバー設定が変更されました。 前: " + old + " / 後: " + kv.Value + "(通信の乗っ取りの可能性があります)");
                }
                nicDns = dns;
            }

            // プロキシ
            string ps = ProxyState();
            if (proxyBase == null)
            {
                proxyBase = proxyLast = ps;
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(InetKey))
                {
                    if (k != null) { pEnable = k.GetValue("ProxyEnable"); pServer = k.GetValue("ProxyServer"); pPac = k.GetValue("AutoConfigURL"); }
                }
            }
            else if (ps != proxyLast)
            {
                Say("注意: プロキシ設定が変更されました (" + ps + ")。身に覚えがなければトレイの「ネットワーク設定を元に戻す」を実行してください。");
                proxyLast = ps;
            }

            // hosts
            string hs = ReadHosts();
            if (hs != null)
            {
                if (hostsBase == null) { hostsBase = hostsLast = hs; }
                else if (hs != hostsLast)
                {
                    Say("注意: hostsファイルが変更されました。身に覚えがなければトレイの「ネットワーク設定を元に戻す」を実行してください。");
                    hostsLast = hs;
                }
            }
        }

        public static string RevertSettings()
        {
            List<string> r = new List<string>();
            try
            {
                if (proxyBase != null)
                {
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(InetKey, true))
                    {
                        if (k != null)
                        {
                            if (pEnable != null) k.SetValue("ProxyEnable", pEnable, RegistryValueKind.DWord); else k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            if (pServer != null) k.SetValue("ProxyServer", pServer); else k.DeleteValue("ProxyServer", false);
                            if (pPac != null) k.SetValue("AutoConfigURL", pPac); else k.DeleteValue("AutoConfigURL", false);
                        }
                    }
                    proxyLast = ProxyState();
                    r.Add("プロキシを起動時の状態に戻しました");
                }
            }
            catch (Exception ex) { r.Add("プロキシの復元に失敗: " + ex.Message); }
            try
            {
                if (hostsBase != null)
                {
                    if (!IsAdmin()) r.Add("hostsの復元には管理者権限が必要です");
                    else { File.WriteAllText(HostsPath, hostsBase); hostsLast = hostsBase; r.Add("hostsを起動時の状態に戻しました"); }
                }
            }
            catch (Exception ex) { r.Add("hostsの復元に失敗: " + ex.Message); }
            return r.Count == 0 ? "復元する設定がありません" : string.Join(" / ", r.ToArray());
        }

        // ---------- ARPスプーフィング(中間者攻撃)の検知 ----------
        static void CheckArp()
        {
            Dictionary<string, string> gws = new Dictionary<string, string>(); // gwIp -> NIC名
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                foreach (GatewayIPAddressInformation g in n.GetIPProperties().GatewayAddresses)
                    if (g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))
                        gws[g.Address.ToString()] = n.Name;
            }
            if (gws.Count == 0) return;
            string o;
            RunHidden("arp", "-a", out o);
            foreach (System.Text.RegularExpressions.Match m in Regex.Matches(o,
                @"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(dynamic|動的)", RegexOptions.IgnoreCase))
            {
                string ip = m.Groups[1].Value;
                string mac = m.Groups[2].Value.ToLowerInvariant();
                if (!gws.ContainsKey(ip)) continue;
                string old;
                if (!gwMac.TryGetValue(ip, out old)) { gwMac[ip] = mac; continue; }
                if (old == mac) continue;
                string ak = "arp|" + ip + "|" + mac;
                if (!alertedKeys.Add(ak)) continue;
                string act = "対処: 管理者権限がないためARPの固定はできません";
                if (IsAdmin())
                {
                    string o2;
                    int rc = RunHidden("netsh", "interface ipv4 add neighbors \"" + gws[ip] + "\" " + ip + " " + old + " store=active", out o2);
                    act = rc == 0 ? "対処: ゲートウェイのMACを元の値(" + old + ")に固定しました" : "対処: ARPの固定に失敗(" + rc + ")";
                }
                Say("ARPスプーフィングの疑い: ゲートウェイ " + ip + " のMACが " + old + " から " + mac + " に変わりました。同じネットワーク内の誰かが通信を盗聴している可能性があります。 / " + act);
            }
        }
    }

    // 作業を邪魔しない通知: フォーカスを奪わない・自動で消える・全画面/プレゼン中は出さない
    class Toast : Form
    {
        static readonly List<Toast> active = new List<Toast>();
        static readonly Dictionary<string, DateTime> recent = new Dictionary<string, DateTime>();
        public static Action ClickAction;
        public static volatile bool NotifyOn = true;
        public static int Pending;

        [DllImport("shell32.dll")]
        static extern int SHQueryUserNotificationState(out int state);

        public static bool UserBusy()
        {
            try
            {
                int st;
                if (SHQueryUserNotificationState(out st) == 0) return st == 2 || st == 3 || st == 4; // 全画面 / D3D全画面 / プレゼン
            }
            catch { }
            return false;
        }

        // level: 0=情報 1=警告 2=脅威
        public static void ShowToast(string title, string text, int level)
        {
            if (!NotifyOn) return;
            if (text.Length > 150) text = text.Substring(0, 147) + "...";
            DateTime t;
            if (recent.TryGetValue(text, out t) && (DateTime.Now - t).TotalSeconds < 30) return;
            if (recent.Count > 200) recent.Clear();
            recent[text] = DateTime.Now;
            if (UserBusy()) { Pending++; return; }
            while (active.Count >= 3) active[0].Close();
            Toast f = new Toast(title, text, level);
            active.Add(f);
            f.Reposition();
            f.Show();
        }

        Toast(string title, string text, int level)
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            Size = new Size(360, 88);
            BackColor = Color.FromArgb(36, 36, 42);
            Opacity = 0.96;
            Color c = level == 2 ? Color.FromArgb(220, 60, 60) : level == 1 ? Color.FromArgb(240, 170, 40) : Color.FromArgb(80, 160, 240);
            Panel bar = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = c };
            Label lt = new Label { Left = 16, Top = 8, Width = 336, Height = 20, ForeColor = Color.White, Font = new Font("Meiryo UI", 9.5f, FontStyle.Bold), Text = title };
            Label lm = new Label { Left = 16, Top = 30, Width = 336, Height = 54, ForeColor = Color.FromArgb(215, 215, 220), Font = new Font("Meiryo UI", 8.5f), Text = text };
            Controls.Add(lt); Controls.Add(lm); Controls.Add(bar);
            MouseEventHandler mc = delegate(object s, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left) { Action a = ClickAction; if (a != null) a(); }
                Close();
            };
            MouseClick += mc; lt.MouseClick += mc; lm.MouseClick += mc; bar.MouseClick += mc;
            System.Windows.Forms.Timer tm = new System.Windows.Forms.Timer();
            tm.Interval = level == 0 ? 5000 : 9000;
            tm.Tick += delegate { tm.Stop(); Close(); };
            tm.Start();
            FormClosed += delegate
            {
                tm.Dispose();
                active.Remove(this);
                foreach (Toast o in active) o.Reposition();
            };
        }

        void Reposition()
        {
            int idx = active.IndexOf(this);
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            Left = wa.Right - Width - 12;
            Top = wa.Bottom - (idx + 1) * (Height + 8);
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x08000000 | 0x00000080; // WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
                return cp;
            }
        }
    }

    class MainForm : Form
    {
        TabControl tabs = new TabControl();
        Label status = new Label();
        ProgressBar bar = new ProgressBar();
        ListView threats = new ListView();
        ListView qlist = new ListView();
        TextBox log = new TextBox();
        CheckBox realtime = new CheckBox();
        Button bQuick, bFull, bCustom, bStop, bQ, bDel, bRestore, bQDel;
        NotifyIcon tray = new NotifyIcon();
        CheckBox autostart = new CheckBox();
        CheckBox fast = new CheckBox();
        CheckBox netCheck = new CheckBox();
        Button bUpd;
        Button bEx;
        volatile bool rtOn;
        bool autoClean;
        System.Windows.Forms.Timer sched = new System.Windows.Forms.Timer();
        DateTime lastUsb = DateTime.MinValue;
        bool exiting;
        bool startHidden;
        bool loading = true;
        volatile bool cancel;
        volatile bool scanning;
        List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        List<Detection> found = new List<Detection>();
        int scanned;

        public MainForm(bool background)
        {
            startHidden = background;
            Text = "MiniGuard ウイルス対策 (" + (IntPtr.Size == 8 ? "x64" : "x86") + ")" + (Engine.IsAdmin() ? " - 管理者" : "");
            Size = new Size(900, 620);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Meiryo UI", 9f);

            tabs.Dock = DockStyle.Fill;
            TabPage t1 = new TabPage("スキャン");
            TabPage t2 = new TabPage("隔離");
            tabs.TabPages.Add(t1);
            tabs.TabPages.Add(t2);
            Controls.Add(tabs);

            // --- スキャンタブ ---
            Panel top = new Panel { Dock = DockStyle.Top, Height = 44 };
            bQuick = Btn("クイックスキャン", 8, QuickScan);
            bFull = Btn("フルスキャン", 130, FullScan);
            bCustom = Btn("フォルダ指定", 245, CustomScan);
            bStop = Btn("停止", 360, delegate { cancel = true; });
            bStop.Enabled = false;
            realtime.Text = "リアルタイム保護";
            realtime.Left = 460; realtime.Top = 12; realtime.AutoSize = true;
            realtime.CheckedChanged += delegate { SetRealtime(realtime.Checked); };
            top.Controls.AddRange(new Control[] { bQuick, bFull, bCustom, bStop, realtime });

            Panel mid = new Panel { Dock = DockStyle.Top, Height = 46 };
            status.Left = 8; status.Top = 4; status.Width = 850; status.Text = "待機中 (シグネチャ: " + Engine.SignatureCount + " 件)";
            bar.Left = 8; bar.Top = 24; bar.Width = 850; bar.Height = 14; bar.Style = ProgressBarStyle.Marquee; bar.MarqueeAnimationSpeed = 0;
            mid.Controls.AddRange(new Control[] { status, bar });

            Panel actions = new Panel { Dock = DockStyle.Bottom, Height = 40 };
            bQ = Btn("選択を隔離", 8, QuarantineSelected);
            bDel = Btn("選択を削除", 130, DeleteSelected);
            fast.Text = "高速モード(メディア等を除外)";
            fast.Left = 250; fast.Top = 14; fast.AutoSize = true; fast.Checked = false;
            fast.CheckedChanged += delegate { Engine.FastMode = fast.Checked; SaveSettingsSafe(); };
            netCheck.Text = "ネットワーク保護";
            netCheck.Left = 470; netCheck.Top = 14; netCheck.AutoSize = true;
            netCheck.CheckedChanged += delegate
            {
                NetGuard.Enabled = netCheck.Checked;
                NetWatch.Enabled = netCheck.Checked;
                SaveSettingsSafe();
                Log("ネットワーク保護: " + (netCheck.Checked ? "ON (ブロック対象 " + NetGuard.Count + " 件)" : "OFF"));
            };
            bUpd = Btn("リスト更新", 620, UpdateFeedsNow);
            bEx = Btn("除外に追加", 740, ExcludeSelected);
            actions.Controls.AddRange(new Control[] { bQ, bDel, fast, netCheck, bUpd, bEx });

            log.Multiline = true; log.ReadOnly = true; log.ScrollBars = ScrollBars.Vertical;
            log.Dock = DockStyle.Bottom; log.Height = 110;

            threats.Dock = DockStyle.Fill; threats.View = View.Details; threats.FullRowSelect = true; threats.MultiSelect = true;
            threats.Columns.Add("種類", 90); threats.Columns.Add("脅威名", 200); threats.Columns.Add("場所", 550);

            t1.Controls.Add(threats);
            t1.Controls.Add(actions);
            t1.Controls.Add(log);
            t1.Controls.Add(mid);
            t1.Controls.Add(top);

            // --- 隔離タブ ---
            Panel qa = new Panel { Dock = DockStyle.Bottom, Height = 40 };
            bRestore = Btn("復元", 8, RestoreSelected);
            bQDel = Btn("完全に削除", 130, QDeleteSelected);
            qa.Controls.AddRange(new Control[] { bRestore, bQDel });
            qlist.Dock = DockStyle.Fill; qlist.View = View.Details; qlist.FullRowSelect = true; qlist.MultiSelect = true;
            qlist.Columns.Add("日時", 140); qlist.Columns.Add("脅威名", 180); qlist.Columns.Add("元の場所", 500);
            t2.Controls.Add(qlist);
            t2.Controls.Add(qa);
            tabs.SelectedIndexChanged += delegate { if (tabs.SelectedIndex == 1) RefreshQuarantine(); };

            autostart.Text = "Windows起動時に自動起動";
            autostart.Left = 600; autostart.Top = 12; autostart.AutoSize = true;
            autostart.CheckedChanged += delegate { if (!loading) SetAutostart(autostart.Checked); };
            top.Controls.Add(autostart);

            // --- タスクトレイ ---
            tray.Icon = SystemIcons.Shield;
            tray.Text = "MiniGuard";
            ContextMenu cm = new ContextMenu();
            cm.MenuItems.Add("開く", delegate { ShowMain(); });
            cm.MenuItems.Add("ネットワーク設定を元に戻す", delegate
            {
                ThreadPool.QueueUserWorkItem(delegate { Log("[ネットワーク] " + NetWatch.RevertSettings()); });
            });
            if (!Engine.IsAdmin())
            {
                cm.MenuItems.Add("管理者権限で再起動", delegate
                {
                    if (Engine.Elevate("/elevated")) { exiting = true; Close(); }
                    else Log("管理者権限への昇格がキャンセルされました");
                });
            }
            MenuItem ntItem = new MenuItem("ポップアップ通知");
            ntItem.Click += delegate { Toast.NotifyOn = !Toast.NotifyOn; SaveSettingsSafe(); };
            cm.MenuItems.Add(ntItem);
            cm.MenuItems.Add("ログを開く", delegate
            {
                try { Process.Start("notepad.exe", System.IO.Path.Combine(Engine.DataDir, "log.txt")); } catch { }
            });
            MenuItem rtItem = new MenuItem("リアルタイム保護");
            rtItem.Click += delegate { realtime.Checked = !realtime.Checked; };
            cm.MenuItems.Add(rtItem);
            cm.MenuItems.Add("-");
            cm.MenuItems.Add("終了", delegate { exiting = true; Close(); });
            cm.Popup += delegate { rtItem.Checked = realtime.Checked; ntItem.Checked = Toast.NotifyOn; };
            tray.ContextMenu = cm;
            tray.DoubleClick += delegate { ShowMain(); };
            tray.Visible = true;

            // --- 定期クイックスキャン(6時間ごと、リアルタイム保護ON時) ---
            sched.Interval = 6 * 60 * 60 * 1000;
            sched.Tick += delegate { if (!scanning && rtOn) { autoClean = true; QuickScan(null, null); } };
            sched.Start();

            // --- 設定の読み込み ---
            bool rt = true, nt = true, fs = false;
            try
            {
                string sf = System.IO.Path.Combine(Engine.DataDir, "settings.txt");
                if (File.Exists(sf))
                {
                    string st = File.ReadAllText(sf);
                    rt = st.Contains("realtime=1");
                    nt = !st.Contains("net=0");
                    fs = st.Contains("fast=1");
                    Toast.NotifyOn = !st.Contains("notify=0");
                }
            }
            catch { }
            NetGuard.Alert = delegate(string m) { Log(m); Notify(m); };
            ProcGuard.Alert = delegate(string m) { Log(m); Notify(m); };
            ProcGuard.OnSuspicious = delegate(Detection d) { AddThreat(d); };
            RansomGuard.Alert = delegate(string m) { Log(m); Notify(m); };
            Log(Engine.IsAdmin() ? "管理者権限で動作中" : "通常権限で動作中(ファイアウォール遮断・ARP固定は無効)");
            NetWatch.Alert = delegate(string m) { Log(m); Notify(m); };
            NetWatch.Start();
            ProcGuard.Start();
            Toast.ClickAction = delegate { ShowMain(); };
            System.Windows.Forms.Timer pend = new System.Windows.Forms.Timer();
            pend.Interval = 15000;
            pend.Tick += delegate
            {
                if (Toast.Pending > 0 && !Toast.UserBusy())
                {
                    int n = Toast.Pending;
                    Toast.Pending = 0;
                    Toast.ShowToast("MiniGuard", "全画面・プレゼン中に " + n + " 件の通知がありました。ログを確認してください。", 1);
                }
            };
            pend.Start();
            NetGuard.LoadLists();
            NetGuard.Start();
            ThreadPool.QueueUserWorkItem(delegate
            {
                if (NetGuard.FeedIsStale())
                {
                    string r = NetGuard.UpdateFeeds();
                    NetGuard.LoadLists();
                    Log(r + " / ブロック対象 " + NetGuard.Count + " 件");
                }
                if (Engine.HashFeedIsStale()) Log(Engine.UpdateHashFeeds());
            });
            autostart.Checked = Engine.AutostartOn;
            loading = false;
            ThreadPool.QueueUserWorkItem(delegate { string ar = Engine.EnsureAutostart(); if (ar != null) Log(ar); });
            realtime.Checked = rt || background;
            fast.Checked = fs;
            netCheck.Checked = nt;

            // 閉じる/最小化でトレイへ(終了はトレイメニューから)
            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (!exiting && e.CloseReason == CloseReason.UserClosing)
                {
                    e.Cancel = true;
                    Hide();
                    return;
                }
                cancel = true;
                SaveSettings();
                SetRealtime(false);
                tray.Visible = false;
                tray.Dispose();
            };
            Resize += delegate { if (WindowState == FormWindowState.Minimized) Hide(); };
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == 0x0219 && m.WParam.ToInt64() == 0x8000 && rtOn) OnDeviceArrival(); // WM_DEVICECHANGE / DBT_DEVICEARRIVAL
        }

        void OnDeviceArrival()
        {
            if ((DateTime.Now - lastUsb).TotalSeconds < 5) return;
            lastUsb = DateTime.Now;
            ThreadPool.QueueUserWorkItem(delegate
            {
                Thread.Sleep(3000);
                foreach (DriveInfo di in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (di.DriveType != DriveType.Removable || !di.IsReady) continue;
                        string root = di.RootDirectory.FullName;
                        Log("[USB] " + root + " を検査します");
                        int n = 0;
                        Engine.Walk(root, delegate(string f)
                        {
                            n++;
                            Detection d = Engine.ScanFile(f);
                            if (d == null) return;
                            if (d.Kind == "マルウェア")
                            {
                                try { Engine.Quarantine(d); Log("[USB] 自動隔離: " + d.Name + " " + d.Path); Notify("USBの脅威を隔離: " + d.Name); }
                                catch { AddThreat(d); }
                            }
                            else { Notify("USBに疑わしいファイル: " + d.Path); AddThreat(d); }
                        }, delegate { return false; });
                        Log("[USB] " + root + " 検査完了 (" + n + " 件)");
                    }
                    catch { }
                }
            });
        }

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden)
            {
                if (!IsHandleCreated) CreateHandle();
                startHidden = false;
                base.SetVisibleCore(false);
                return;
            }
            base.SetVisibleCore(value);
        }

        void ShowMain()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        void SetAutostart(bool on)
        {
            string r = Engine.ApplyAutostart(on);
            Log(r);
            loading = true;
            autostart.Checked = Engine.AutostartOn;
            loading = false;
            SaveSettingsSafe();
        }

        void SaveSettings()
        {
            try
            {
                Directory.CreateDirectory(Engine.DataDir);
                File.WriteAllText(System.IO.Path.Combine(Engine.DataDir, "settings.txt"),
                    "realtime=" + (realtime.Checked ? "1" : "0") + "\r\nnet=" + (netCheck.Checked ? "1" : "0") + "\r\nfast=" + (fast.Checked ? "1" : "0") + "\r\nnotify=" + (Toast.NotifyOn ? "1" : "0") + "\r\naskadmin=" + (Engine.AskAdmin ? "1" : "0")
                    + "\r\nautostart=" + (Engine.AutostartOn ? "1" : "0") + "\r\ntaskpath=" + Engine.TaskPath);
            }
            catch { }
        }

        void SaveSettingsSafe() { if (!loading && !exiting) SaveSettings(); }

        void Notify(string text)
        {
            UI(delegate
            {
                int lv = (text.Contains("疑わしい") || text.StartsWith("注意")) ? 1 : 2;
                Toast.ShowToast(lv == 1 ? "MiniGuard: 警告" : "MiniGuard: 脅威を検知", text, lv);
            });
        }

        void ExcludeSelected(object s, EventArgs e)
        {
            foreach (ListViewItem it in new List<ListViewItem>(threats.SelectedItems.Cast<ListViewItem>()))
            {
                Detection d = (Detection)it.Tag;
                try { Engine.AddExclusion(d.Path); threats.Items.Remove(it); Log("除外に追加: " + d.Path); }
                catch (Exception ex) { Log("除外の追加に失敗: " + ex.Message); }
            }
        }

        void OnFsRenamed(object sender, RenamedEventArgs e)
        {
            RansomGuard.OnRename(e.OldFullPath, e.FullPath);
            OnFsEvent(sender, e);
        }

        void OnFsDeleted(object sender, FileSystemEventArgs e)
        {
            RansomGuard.OnDelete(e.FullPath);
        }

        void UpdateFeedsNow(object s, EventArgs e)
        {
            bUpd.Enabled = false;
            Log("ブロックリストを更新中...");
            ThreadPool.QueueUserWorkItem(delegate
            {
                string r = NetGuard.UpdateFeeds();
                NetGuard.LoadLists();
                Log(r + " / ブロック対象 " + NetGuard.Count + " 件");
                Log(Engine.UpdateHashFeeds());
                UI(delegate { bUpd.Enabled = true; });
            });
        }

        Button Btn(string text, int left, EventHandler click)
        {
            Button b = new Button { Text = text, Left = left, Top = 8, Width = 112, Height = 28 };
            b.Click += click;
            return b;
        }

        void UI(Action a)
        {
            if (IsDisposed) return;
            try { if (InvokeRequired) BeginInvoke(a); else a(); } catch { }
        }

        void Log(string s)
        {
            Engine.WriteLog(s);
            UI(delegate { log.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + s + "\r\n"); });
        }

        // ---- スキャン ----
        void QuickScan(object s, EventArgs e)
        {
            List<string> dirs = new List<string>();
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Desktop));
            dirs.Add(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            dirs.Add(System.IO.Path.GetTempPath());
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
            dirs.AddRange(Engine.GetStartupFiles());
            dirs.AddRange(Engine.GetProcessFiles());
            StartScan(dirs, "クイックスキャン");
        }

        void FullScan(object s, EventArgs e)
        {
            if (MessageBox.Show("フルスキャンは時間がかかります。開始しますか?", "確認", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            List<string> dirs = new List<string>();
            foreach (DriveInfo d in DriveInfo.GetDrives())
                if (d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable || d.DriveType == DriveType.Network))
                    dirs.Add(d.RootDirectory.FullName);
            StartScan(dirs, "フルスキャン");
        }

        void CustomScan(object s, EventArgs e)
        {
            using (FolderBrowserDialog fb = new FolderBrowserDialog())
            {
                if (fb.ShowDialog() != DialogResult.OK) return;
                StartScan(new List<string> { fb.SelectedPath }, "カスタムスキャン");
            }
        }

        void StartScan(List<string> targets, string label)
        {
            if (scanning) return;
            scanning = true; cancel = false; scanned = 0;
            found.Clear(); threats.Items.Clear();
            bQuick.Enabled = bFull.Enabled = bCustom.Enabled = false; bStop.Enabled = true;
            bar.MarqueeAnimationSpeed = 30;
            Log(label + " 開始");
            Thread t = new Thread(delegate()
            {
                BlockingCollection<string> q = new BlockingCollection<string>(4096);
                int nw = Math.Max(2, Environment.ProcessorCount);
                List<Thread> workers = new List<Thread>();
                for (int i = 0; i < nw; i++)
                {
                    Thread w = new Thread(delegate()
                    {
                        foreach (string f in q.GetConsumingEnumerable())
                        {
                            if (cancel) continue;
                            int c = Interlocked.Increment(ref scanned);
                            if ((c & 63) == 0) { string fp = f; UI(delegate { status.Text = scanned + " 件 スキャン中: " + Shorten(fp); }); }
                            Detection d = Engine.ScanFile(f);
                            if (d != null) AddThreat(d);
                        }
                    });
                    w.IsBackground = true;
                    w.Start();
                    workers.Add(w);
                }
                foreach (string dir in targets)
                {
                    if (File.Exists(dir)) { q.Add(dir); continue; }
                    Engine.Walk(dir, delegate(string f) { q.Add(f); }, delegate { return cancel; });
                }
                q.CompleteAdding();
                foreach (Thread w in workers) w.Join();
                Engine.SaveCache();
                UI(delegate
                {
                    scanning = false;
                    autoClean = false;
                    bQuick.Enabled = bFull.Enabled = bCustom.Enabled = true; bStop.Enabled = false;
                    bar.MarqueeAnimationSpeed = 0;
                    status.Text = (cancel ? "中断" : "完了") + ": " + scanned + " 件をスキャン、脅威 " + found.Count + " 件";
                    Log(label + (cancel ? " 中断" : " 完了") + " (" + scanned + " 件 / 脅威 " + found.Count + " 件)");
                });
            });
            t.IsBackground = true;
            t.Start();
        }

        static string Shorten(string p) { return p.Length > 90 ? "..." + p.Substring(p.Length - 87) : p; }

        void AddThreat(Detection d)
        {
            if (autoClean && d.Kind == "マルウェア")
            {
                try
                {
                    Engine.Quarantine(d);
                    Log("[定期スキャン] 自動隔離: " + d.Name + " " + d.Path);
                    Notify("脅威を隔離しました: " + d.Name);
                    return;
                }
                catch { }
            }
            lock (found) found.Add(d);
            UI(delegate
            {
                ListViewItem it = new ListViewItem(new string[] { d.Kind, d.Name, d.Path });
                it.Tag = d;
                if (d.Kind == "マルウェア") it.ForeColor = Color.Firebrick;
                threats.Items.Add(it);
                Log("検出: " + d.Name + " (" + d.Kind + ") " + d.Path);
            });
        }

        void QuarantineSelected(object s, EventArgs e)
        {
            foreach (ListViewItem it in new List<ListViewItem>(threats.SelectedItems.Cast<ListViewItem>()))
            {
                Detection d = (Detection)it.Tag;
                try { Engine.Quarantine(d); threats.Items.Remove(it); Log("隔離しました: " + d.Path); }
                catch (Exception ex) { Log("隔離失敗: " + d.Path + " - " + ex.Message); }
            }
        }

        void DeleteSelected(object s, EventArgs e)
        {
            if (threats.SelectedItems.Count == 0) return;
            if (MessageBox.Show("選択したファイルを完全に削除しますか?", "確認", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            foreach (ListViewItem it in new List<ListViewItem>(threats.SelectedItems.Cast<ListViewItem>()))
            {
                Detection d = (Detection)it.Tag;
                try { File.SetAttributes(d.Path, FileAttributes.Normal); File.Delete(d.Path); threats.Items.Remove(it); Log("削除しました: " + d.Path); }
                catch (Exception ex) { Log("削除失敗: " + d.Path + " - " + ex.Message); }
            }
        }

        // ---- 隔離タブ ----
        void RefreshQuarantine()
        {
            qlist.Items.Clear();
            foreach (Engine.QItem q in Engine.ListQuarantine())
            {
                ListViewItem it = new ListViewItem(new string[] { q.Date, q.Name, q.OrigPath });
                it.Tag = q;
                qlist.Items.Add(it);
            }
        }

        void RestoreSelected(object s, EventArgs e)
        {
            if (qlist.SelectedItems.Count == 0) return;
            if (MessageBox.Show("復元すると危険なファイルが元の場所に戻ります。続行しますか?", "警告", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            foreach (ListViewItem it in new List<ListViewItem>(qlist.SelectedItems.Cast<ListViewItem>()))
            {
                try { string p = Engine.Restore((Engine.QItem)it.Tag); Log("復元: " + p); }
                catch (Exception ex) { Log("復元失敗: " + ex.Message); }
            }
            RefreshQuarantine();
        }

        void QDeleteSelected(object s, EventArgs e)
        {
            if (qlist.SelectedItems.Count == 0) return;
            foreach (ListViewItem it in new List<ListViewItem>(qlist.SelectedItems.Cast<ListViewItem>()))
                Engine.DeleteQuarantined((Engine.QItem)it.Tag);
            RefreshQuarantine();
        }

        // ---- リアルタイム保護 ----
        void SetRealtime(bool on)
        {
            rtOn = on;
            ProcGuard.Enabled = on;
            RansomGuard.Enabled = on;
            foreach (FileSystemWatcher w in watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
            watchers.Clear();
            if (!on) { SaveSettingsSafe(); Log("リアルタイム保護: OFF"); return; }
            RansomGuard.EnsureCanaries();
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string[] dirs = {
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                System.IO.Path.Combine(profile, "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                System.IO.Path.GetTempPath()
            };
            foreach (string d in dirs)
            {
                try
                {
                    if (!Directory.Exists(d)) continue;
                    FileSystemWatcher w = new FileSystemWatcher(d);
                    w.IncludeSubdirectories = true;
                    w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime;
                    w.Created += OnFsEvent; w.Changed += OnFsEvent; w.Renamed += OnFsRenamed; w.Deleted += OnFsDeleted;
                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                catch { }
            }
            SaveSettingsSafe();
            Log("リアルタイム保護: ON (" + watchers.Count + " フォルダ)");
        }

        HashSet<string> recent = new HashSet<string>();

        void OnFsEvent(object sender, FileSystemEventArgs e)
        {
            string path = e.FullPath;
            if (RansomGuard.IsCanary(path)) RansomGuard.CanaryEvent(path);
            lock (recent) { if (!recent.Add(path)) return; }
            ThreadPool.QueueUserWorkItem(delegate
            {
                Thread.Sleep(1000); // 書き込み完了待ち
                lock (recent) recent.Remove(path);
                Detection d = Engine.ScanFile(path);
                if (d == null) return;
                if (d.Kind == "マルウェア")
                {
                    try { Engine.Quarantine(d); Log("[RT] 自動隔離: " + d.Name + " " + d.Path); Notify("脅威を隔離しました: " + d.Name); }
                    catch (Exception ex) { Log("[RT] 隔離失敗: " + d.Path + " - " + ex.Message); AddThreat(d); }
                }
                else { Log("[RT] 疑わしい: " + d.Name + " " + d.Path); Notify("疑わしいファイル: " + d.Path); AddThreat(d); }
            });
        }
    }


    class ElevateDialog : Form
    {
        public CheckBox NoMore = new CheckBox();

        [DllImport("user32.dll")]
        static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        public ElevateDialog()
        {
            Text = "MiniGuard - 管理者権限";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false; MinimizeBox = false;
            TopMost = true;
            Font = new Font("Meiryo UI", 9f);
            ClientSize = new Size(460, 230);

            Label title = new Label { Left = 16, Top = 14, Width = 428, Height = 24, Font = new Font("Meiryo UI", 11f, FontStyle.Bold), Text = "管理者権限で実行しますか?" };
            Label desc = new Label
            {
                Left = 16, Top = 46, Width = 428, Height = 110,
                Text = "管理者権限で実行すると、次の機能が使えるようになります。\r\n\r\n"
                     + "  ・ファイアウォールによる、不審な通信の遮断\r\n"
                     + "  ・ARPスプーフィング(盗聴)対策\r\n"
                     + "  ・hostsファイルの復元\r\n\r\n"
                     + "「このまま実行」を選んでも、ほかの保護機能は動作します。"
            };
            NoMore.Text = "今後このメッセージを表示しない";
            NoMore.Left = 16; NoMore.Top = 160; NoMore.AutoSize = true;

            Button yes = new Button { Text = "管理者として実行", Left = 150, Top = 188, Width = 150, Height = 30, DialogResult = DialogResult.Yes, FlatStyle = FlatStyle.System };
            Button no = new Button { Text = "このまま実行", Left = 310, Top = 188, Width = 134, Height = 30, DialogResult = DialogResult.No };
            Controls.AddRange(new Control[] { title, desc, NoMore, yes, no });
            AcceptButton = yes;
            CancelButton = no;
            yes.HandleCreated += delegate { try { SendMessage(yes.Handle, 0x160C, IntPtr.Zero, (IntPtr)1); } catch { } }; // UACシールド表示
        }
    }

    static class Program
    {
        const string MutexName = "Local\\MiniGuard_SingleInstance";

        static bool InstanceRunning()
        {
            try
            {
                Mutex ex;
                if (Mutex.TryOpenExisting(MutexName, out ex)) { ex.Close(); return true; }
                return false;
            }
            catch (UnauthorizedAccessException) { return true; }
            catch { return false; }
        }

        static void AlreadyRunning()
        {
            MessageBox.Show("MiniGuard はすでにバックグラウンドで動作中です。\nタスクトレイのアイコンから開いてください。", "MiniGuard");
        }

        [STAThread]
        static void Main(string[] args)
        {
            bool background = false, elevated = false;
            foreach (string a in args)
            {
                string l = a.ToLowerInvariant();
                if (l == "/background" || l == "-background") background = true;
                if (l == "/elevated") elevated = true;
            }
            foreach (string a in args)
                if (a.ToLowerInvariant() == "/removetask") { if (Engine.IsAdmin()) Engine.DeleteTask(); return; }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Engine.LoadAskAdmin();

            if (!elevated && InstanceRunning())
            {
                if (!background) AlreadyRunning();
                return;
            }

            // 通常権限で手動起動したときだけ、管理者権限で実行するか確認する(自動起動時は出さない)
            if (!background && !elevated && !Engine.IsAdmin() && Engine.AskAdmin)
            {
                using (ElevateDialog dlg = new ElevateDialog())
                {
                    DialogResult r = dlg.ShowDialog();
                    if (dlg.NoMore.Checked) Engine.SetAskAdmin(false);
                    if (r == DialogResult.Yes)
                    {
                        if (Engine.Elevate("/elevated")) return; // 昇格した新しいプロセスに任せる
                        // UACをキャンセルした場合は、通常権限のまま続行
                    }
                }
            }

            Mutex m = null;
            bool created = false;
            try
            {
                // 昇格して再起動した場合は、元のプロセスの終了を最大10秒待つ
                for (int i = 0; i < (elevated ? 20 : 1) && !created; i++)
                {
                    m = new Mutex(true, MutexName, out created);
                    if (!created) { m.Close(); m = null; if (elevated) Thread.Sleep(500); }
                }
            }
            catch (UnauthorizedAccessException) { created = false; }
            if (!created)
            {
                if (!background) AlreadyRunning();
                return;
            }
            try
            {
                Engine.InitAll();
                Application.Run(new MainForm(background));
            }
            finally
            {
                try { m.ReleaseMutex(); } catch { }
                m.Close();
            }
        }
    }
}
