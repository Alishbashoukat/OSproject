using System.Diagnostics;
using System.Net;
using System.Net.Mail;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:5000");
var app = builder.Build();

app.Use(async (ctx, next) =>
{
    if (!IsLocal(ctx) && (ctx.Request.Path == "/" || ctx.Request.Path == "/index.html"))
        ctx.Request.Path = "/phone.html";
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

var cfg = app.Configuration;
var gate = new object();
string stage = "Locked";
string otp = "";
DateTime otpExpiry = DateTime.MinValue;
int otpFails = 0;
DateTime otpBlockedUntil = DateTime.MinValue;
int pwFails = 0;
DateTime pwBlockedUntil = DateTime.MinValue;
string phoneToken = "";
int tokenFails = 0;
DateTime tokenExpiry = DateTime.MinValue;

string sessionId = "";
string sessionUser = "";
string sessionMethod = "";
bool accessGranted = false;
var logGate = new object();
//login log.txt 
string logPath = OperatingSystem.IsLinux()
    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "oslock-logs", "login_log.txt")
    : Path.Combine(app.Environment.ContentRootPath, "login_log.txt");

// Linux only
bool lockMode = cfg.GetValue<bool>("LockMode", true);
Process? kiosk = null;
System.Threading.Timer? watchdog = null;
DateTime lastKioskStart = DateTime.MinValue;
bool shuttingDown = false;
// Linux (GNOME) only, optional: switch off Alt+Tab, Super, Ctrl+Alt+T... while locked. Off unless BlockShortcuts=true.
bool blockShortcuts = cfg.GetValue<bool>("BlockShortcuts", false);
bool shortcutsBlocked = false;
string shortcutBackupPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "oslock-logs", "shortcuts_backup.json");

bool IsLocal(HttpContext c) =>
    c.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip);

void Log(string ev, string details = "")
{
    try
    {
        string line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] SESSION={sessionId} USER={sessionUser} EVENT={ev} {details}".TrimEnd();
        lock (logGate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);
            File.AppendAllText(logPath, line + Environment.NewLine);
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[LOG ERROR] Could not write to {logPath}: {ex.Message}");
    }
}

void Logout(string reason)
{
    bool was;
    lock (gate) { was = accessGranted; accessGranted = false; stage = "Locked"; otp = ""; phoneToken = ""; }
    if (was) Log("LOGOUT", $"REASON={reason}");
}

string? GetLanIp()
{
    foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
    {
        if (n.OperationalStatus != OperationalStatus.Up) continue;

        if (n.NetworkInterfaceType is NetworkInterfaceType.Loopback
            or NetworkInterfaceType.Tunnel) continue;

        var p = n.GetIPProperties();

        if (p.GatewayAddresses.Count == 0) continue;

        foreach (var a in p.UnicastAddresses)
        {
            if (a.Address.AddressFamily != AddressFamily.InterNetwork)
                continue;

            string ip = a.Address.ToString();

            // Skip VirtualBox NAT network
            if (ip.StartsWith("10.0.2."))
                continue;

            return ip;
        }
    }

    return null;
}


bool CheckPassword(string user, string pass)
{
    if (string.IsNullOrEmpty(pass)) return false;
    if (OperatingSystem.IsWindows())
    {
        bool ok = WinAuth.LogonUser(user, Environment.MachineName, pass, 3, 0, out var h);
        if (ok) WinAuth.CloseHandle(h);
        return ok;
    }
    if (OperatingSystem.IsLinux()) return PamAuth.Check(user, pass);
    return false;
}

async Task<Result> SendNewOtp()
{
    string code = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
    lock (gate) { otp = code; otpExpiry = DateTime.UtcNow.AddMinutes(5); otpFails = 0; }
    string toEmail = cfg["Mail:ReceiverEmail"] ?? "";

    bool mailOn = cfg.GetValue<bool>("Mail:Enabled");
    if (cfg.GetValue<bool>("ShowOtpInConsole") || !mailOn)
        Console.WriteLine($"[DEMO] OTP = {code}");
    if (!mailOn) { Log("OTP_GENERATED", $"OTP={code} EMAIL=OFF"); return new Result(true, "Email is off; the OTP is in the console."); }

    try
    {
        using var client = new SmtpClient(cfg["Mail:SmtpHost"], cfg.GetValue<int>("Mail:SmtpPort"))
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(cfg["Mail:SenderEmail"], cfg["Mail:AppPassword"]),
            Timeout = 20000
        };
        using var msg = new MailMessage(cfg["Mail:SenderEmail"]!, cfg["Mail:ReceiverEmail"]!)
        {
            Subject = "Your login OTP",
            Body = $"Your OTP: {code}\nIt will expire in 5 minutes."
        };
        await client.SendMailAsync(msg);
        Log("OTP_EMAIL_SENT", $"OTP={code} TO={toEmail}");
        return new Result(true, "The OTP has been sent to your email.");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[EMAIL ERROR] {ex.GetType().Name}: {ex.Message} | {ex.InnerException?.Message}");
        Log("OTP_EMAIL_FAILED", $"OTP={code} TO={toEmail} ERROR={ex.GetType().Name}");
        return new Result(false, "Could not send the email. Check the output window for [EMAIL ERROR].");
    }
}

async Task<Result> TryLogin(string user, string password, string method, string from)
{
    lock (gate)
    {
        if (stage == "OtpPending")
            return new Result(false, "An OTP has already been requested. Enter the code in the popup.");
        if (DateTime.UtcNow < pwBlockedUntil)
            return new Result(false, "Too many failed attempts. Try again in 60 seconds.");
    }
    if (!CheckPassword(user, password))
    {
        lock (gate)
        {
            pwFails++;
            if (pwFails >= 5) { pwBlockedUntil = DateTime.UtcNow.AddSeconds(60); pwFails = 0; }
        }
        return new Result(false, "Incorrect password.");
    }
    lock (gate)
    {
        pwFails = 0;
        sessionId = Guid.NewGuid().ToString("N")[..6];
        sessionUser = user; sessionMethod = method; accessGranted = false;
    }
    Log("PASSWORD_OK", $"METHOD={method} FROM={from}");

    var res = await SendNewOtp();
    if (!res.success) return res;
    lock (gate) { stage = "OtpPending"; }
    return res;
}

// OTP check: shared by the laptop popup and the phone page
Result VerifyOtp(string? code, string via)
{
    lock (gate)
    {
        if (stage != "OtpPending") return new Result(false, "Enter your password first.");
        string entered = code?.Trim() ?? "";
        if (DateTime.UtcNow < otpBlockedUntil)
        {
            Log("OTP_ENTERED", $"VIA={via} ENTERED={entered} RESULT=BLOCKED");
            return new Result(false, "Too many failed attempts. Wait 60 seconds.");
        }
        if (DateTime.UtcNow > otpExpiry)
        {
            Log("OTP_ENTERED", $"VIA={via} ENTERED={entered} RESULT=EXPIRED");
            return new Result(false, "The OTP has expired. Request a new code.");
        }
        if (entered == otp)
        {
            Log("OTP_ENTERED", $"VIA={via} ENTERED={entered} RESULT=CORRECT");
            stage = "Unlocked"; otp = ""; phoneToken = ""; accessGranted = true;
            Log("DESKTOP_ACCESS_GRANTED", $"METHOD={sessionMethod}");
            return new Result(true, "Unlocked");
        }
        Log("OTP_ENTERED", $"VIA={via} ENTERED={entered} RESULT=WRONG");
        otpFails++;
        if (otpFails >= 5) { otpBlockedUntil = DateTime.UtcNow.AddSeconds(60); otpFails = 0; }
        return new Result(false, "Incorrect OTP.");
    }
}

// ================= Linux only: kiosk browser =================

int RunTool(string file, params string[] args)
{
    try
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var pr = Process.Start(psi)!;
        pr.WaitForExit(3000);
        return pr.HasExited ? pr.ExitCode : -1;
    }
    catch { return -1; }
}

string? FindBrowser(out bool isFirefox)
{
    isFirefox = false;
    string[] names = { "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge", "firefox" };
    var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':', StringSplitOptions.RemoveEmptyEntries);
    foreach (var n in names)
        foreach (var d in dirs)
        {
            string full = Path.Combine(d, n);
            if (File.Exists(full)) { isFirefox = n == "firefox"; return full; }
        }
    return null;
}

bool IsKioskRunning() => RunTool("pgrep", "-f", "oslock-profile") == 0;

void StartKiosk()
{
    try
    {
        lastKioskStart = DateTime.UtcNow;
        if (blockShortcuts && lockMode) _ = Task.Run(BlockShortcuts);
        string? exe = FindBrowser(out bool ff);
        if (exe == null) { Console.WriteLine("[KIOSK] No browser found. Install Chromium or Firefox."); return; }

        // A non-hidden folder: snap versions of Chromium/Firefox cannot write to hidden folders
        string profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "oslock-profile");
        Directory.CreateDirectory(profile);

        var psi = new ProcessStartInfo(exe) { UseShellExecute = false };
        if (ff)
        {
            if (lockMode) psi.ArgumentList.Add("--kiosk");
            psi.ArgumentList.Add("--no-remote");
            psi.ArgumentList.Add("--profile");
            psi.ArgumentList.Add(profile);
        }
        else
        {
            psi.ArgumentList.Add(lockMode ? "--kiosk" : "--start-maximized");
            psi.ArgumentList.Add($"--user-data-dir={profile}");
            psi.ArgumentList.Add("--no-first-run");
            psi.ArgumentList.Add("--no-default-browser-check");
            psi.ArgumentList.Add("--disable-session-crashed-bubble");
        }
        psi.ArgumentList.Add("http://localhost:5000/");
        kiosk = Process.Start(psi);
        Console.WriteLine($"[KIOSK] Lock screen started: {exe}");
    }
    catch (Exception ex) { Console.WriteLine($"[KIOSK ERROR] {ex.Message}"); }
}

void StopKiosk()
{
    try { if (kiosk != null && !kiosk.HasExited) kiosk.Kill(true); } catch { }
    kiosk = null;
    RunTool("pkill", "-f", "oslock-profile");   // also close child processes of wrapper scripts
}

// After a correct OTP on Linux, close the kiosk browser so the desktop is visible
Result AfterVerify(Result r)
{
    if (r.success && OperatingSystem.IsLinux())
        _ = Task.Delay(800).ContinueWith(_ => { StopKiosk(); RestoreShortcuts(); });
    return r;
}

// If someone closes the kiosk (for example Alt+F4) before the OTP is correct, open it again
void KioskWatchdog()
{
    try
    {
        if (shuttingDown || !lockMode) return;
        string st; lock (gate) { st = stage; }
        if (st == "Unlocked") return;
        if ((DateTime.UtcNow - lastKioskStart).TotalSeconds < 2) return;
        if (!IsKioskRunning()) StartKiosk();
    }
    catch { }
}

// ---- GNOME shortcut blocking (uses the "gsettings" tool that comes with Ubuntu) ----

string? RunToolOut(string file, params string[] args)
{
    try
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var pr = Process.Start(psi)!;
        string o = pr.StandardOutput.ReadToEnd();
        pr.WaitForExit(3000);
        return pr.ExitCode == 0 ? o : null;
    }
    catch { return null; }
}

List<(string schema, string key)> ShortcutKeys()
{
    var l = new List<(string, string)>();
    foreach (var k in new[] { "switch-applications", "switch-applications-backward", "switch-windows", "switch-windows-backward",
                              "switch-group", "switch-group-backward", "close", "minimize", "show-desktop", "panel-main-menu",
                              "panel-run-dialog", "switch-to-workspace-left", "switch-to-workspace-right",
                              "switch-to-workspace-up", "switch-to-workspace-down" })
        l.Add(("org.gnome.desktop.wm.keybindings", k));
    l.Add(("org.gnome.mutter", "overlay-key"));                                   // Super key alone
    foreach (var k in new[] { "toggle-overview", "toggle-application-view" })
        l.Add(("org.gnome.shell.keybindings", k));
    for (int i = 1; i <= 9; i++) l.Add(("org.gnome.shell.keybindings", $"switch-to-application-{i}"));
    foreach (var k in new[] { "terminal", "logout", "home", "www", "help", "search" })   // Ctrl+Alt+T, Ctrl+Alt+Del...
        l.Add(("org.gnome.settings-daemon.plugins.media-keys", k));
    return l;
}

void BlockShortcuts()
{
    try
    {
        if (!OperatingSystem.IsLinux() || shortcutsBlocked) return;
        var saved = new Dictionary<string, string>();
        foreach (var (schema, key) in ShortcutKeys())
        {
            string? val = RunToolOut("gsettings", "get", schema, key);
            if (val != null) saved[$"{schema}|{key}"] = val.Trim();
        }
        if (saved.Count == 0) { Console.WriteLine("[SHORTCUTS] gsettings not available (not GNOME?). Nothing blocked."); return; }

        Directory.CreateDirectory(Path.GetDirectoryName(shortcutBackupPath)!);
        File.WriteAllText(shortcutBackupPath, JsonSerializer.Serialize(saved));   // so they can be restored even after a crash
        foreach (var kv in saved)
        {
            var parts = kv.Key.Split('|');
            RunTool("gsettings", "set", parts[0], parts[1], kv.Value.StartsWith("'") ? "''" : "@as []");
        }
        shortcutsBlocked = true;
        Console.WriteLine($"[SHORTCUTS] {saved.Count} shortcuts switched off while locked.");
    }
    catch (Exception ex) { Console.WriteLine($"[SHORTCUTS ERROR] {ex.Message}"); }
}

void RestoreShortcuts()
{
    try
    {
        if (!OperatingSystem.IsLinux() || !File.Exists(shortcutBackupPath)) return;
        var saved = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(shortcutBackupPath));
        if (saved != null)
            foreach (var kv in saved)
            {
                var parts = kv.Key.Split('|');
                RunTool("gsettings", "set", parts[0], parts[1], kv.Value);
            }
        File.Delete(shortcutBackupPath);
        shortcutsBlocked = false;
        Console.WriteLine("[SHORTCUTS] Shortcuts restored.");
    }
    catch (Exception ex) { Console.WriteLine($"[SHORTCUTS ERROR] {ex.Message}"); }
}

app.MapGet("/api/user", () => new { name = Environment.UserName });
app.MapGet("/api/platform", () => new { kiosk = OperatingSystem.IsLinux() });
app.MapGet("/api/status", () => { lock (gate) { return new { stage }; } });

// Flow 1: password on the laptop
app.MapPost("/api/login", async (HttpContext c, LoginBody b) =>
{
    if (!IsLocal(c)) return Results.Json(new Result(false, "This only works from the laptop."), statusCode: 403);
    string user = string.IsNullOrWhiteSpace(b.username) ? Environment.UserName : b.username.Trim();
    return Results.Json(await TryLogin(user, b.password ?? "", "Laptop", c.Connection.RemoteIpAddress?.ToString() ?? "?"));
});

// Flow 2 step 1: the laptop creates the phone link
app.MapPost("/api/phone/start", (HttpContext c) =>
{
    if (!IsLocal(c)) return Results.Json(new { success = false, message = "Laptop only." }, statusCode: 403);
    string? ip = GetLanIp();
    if (ip == null) return Results.Json(new { success = false, message = "Could not find a WiFi IP. Is the laptop connected to WiFi?" });
    string t = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();   // 6-digit code
    lock (gate) { phoneToken = t; tokenFails = 0; tokenExpiry = DateTime.UtcNow.AddMinutes(5); }
    return Results.Json(new { success = true, url = $"{ip}:5000   Code: {t}", address = $"{ip}:5000", code = t });
});

// Flow 2 step 2: password from the phone
app.MapPost("/api/phone/login", async (HttpContext c, PhoneBody b) =>
{
    lock (gate)
    {
        if (phoneToken == "" || b.token?.Trim() != phoneToken || DateTime.UtcNow > tokenExpiry)
        {
            if (phoneToken != "" && ++tokenFails >= 5) phoneToken = "";   // code is disabled after 5 wrong attempts
            return Results.Json(new Result(false, "The code is wrong or has expired. Generate a new code on the laptop."));
        }
    }
    var res = await TryLogin(Environment.UserName, b.password ?? "", "Phone", c.Connection.RemoteIpAddress?.ToString() ?? "?");
    // The link stays valid for 10 more minutes so the OTP can be entered
    if (res.success) lock (gate) { tokenExpiry = DateTime.UtcNow.AddMinutes(10); }
    return Results.Json(res);
});

// OTP popup (laptop only)
app.MapPost("/api/otp/verify", (HttpContext c, CodeBody b) =>
{
    if (!IsLocal(c)) return Results.Json(new Result(false, "This route is for the laptop only."), statusCode: 403);
    return Results.Json(AfterVerify(VerifyOtp(b.code, "Laptop popup")));
});

// OTP from the phone (only the phone whose link is still valid)
app.MapPost("/api/phone/otp", (PhoneOtpBody b) =>
{
    lock (gate)
    {
        if (phoneToken == "" || b.token != phoneToken || DateTime.UtcNow > tokenExpiry)
            return Results.Json(new Result(false, "The link has expired. Generate a new link on the laptop."));
    }
    return Results.Json(AfterVerify(VerifyOtp(b.code, "Phone page")));
});

app.MapPost("/api/otp/resend", async (HttpContext c) =>
{
    if (!IsLocal(c)) return Results.Json(new Result(false, "Laptop only."), statusCode: 403);
    lock (gate) { if (stage != "OtpPending") return Results.Json(new Result(false, "Enter your password first.")); }
    return Results.Json(await SendNewOtp());
});

app.MapPost("/api/lock", (HttpContext c) =>
{
    if (!IsLocal(c)) return Results.StatusCode(403);
    Logout("Manual lock");
    return Results.Ok();
});
// Called by the OTPwindow app or on Windows logoff
app.MapPost("/api/logout", (HttpContext c, string? reason) =>
{
    if (!IsLocal(c)) return Results.StatusCode(403);
    Logout(reason ?? "Unknown");
    return Results.Ok();
});
app.Lifetime.ApplicationStopping.Register(() =>
{
    shuttingDown = true;
    watchdog?.Dispose();
    Logout("Server stopped");
    if (OperatingSystem.IsLinux()) { StopKiosk(); RestoreShortcuts(); }
    // Also close the OTP popup app
    if (OperatingSystem.IsWindows())
        try { foreach (var pr in Process.GetProcessesByName("OTPwindow")) pr.Kill(); } catch { }
});

// Starts the OTP popup app (OTPwindow.exe) automatically so it does not need to be launched separately
void StartPopup()
{
    try
    {
        if (Process.GetProcessesByName("OTPwindow").Length > 0) return;   // already running

        string root = app.Environment.ContentRootPath;
        string? exe = Path.Combine(AppContext.BaseDirectory, "OTPwindow.exe");
        if (!File.Exists(exe))
        {
            string bin = Path.GetFullPath(Path.Combine(root, "..", "OTPwindow", "bin"));
            exe = Directory.Exists(bin)
                ? Directory.GetFiles(bin, "OTPwindow.exe", SearchOption.AllDirectories)
                           .OrderByDescending(File.GetLastWriteTime).FirstOrDefault()
                : null;
        }
        if (exe == null)
        {
            Console.WriteLine("[POPUP] OTPwindow.exe not found. Use Build > Rebuild Solution.");
            return;
        }
        Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(exe)! });
        Console.WriteLine($"[POPUP] OTP popup started: {exe}");
    }
    catch (Exception ex) { Console.WriteLine($"[POPUP ERROR] {ex.Message}"); }
}

// The lock screen opens as soon as the server starts.
// Windows: the OTPwindow app (login happens in it). Linux: a kiosk browser.
app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"[LOG] Log file: {logPath}");
    if (OperatingSystem.IsLinux())
    {
        Log("SERVER_STARTED", $"OS={RuntimeInformation.OSDescription} LOCKMODE={lockMode}");
        RestoreShortcuts();   // in case an earlier run ended without restoring
        StartKiosk();
        if (lockMode) watchdog = new System.Threading.Timer(_ => KioskWatchdog(), null, 2000, 1000);
        return;
    }
    StartPopup();
});

app.Run();

record Result(bool success, string message);
record LoginBody(string? username, string? password);
record PhoneBody(string? token, string? password);
record CodeBody(string? code);
record PhoneOtpBody(string? token, string? code);

static class WinAuth
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(string user, string? domain, string password,
        int logonType, int provider, out IntPtr token);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}

// Linux only: the real Linux password is checked with PAM (libpam, the system's own login library)
#pragma warning disable CS0649, CS0169   // the PAM structs are only filled by native code
static class PamAuth
{
    [StructLayout(LayoutKind.Sequential)]
    private struct PamMessage { public int MsgStyle; public IntPtr Msg; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PamResponse { public IntPtr Resp; public int RespRetcode; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PamConv { public IntPtr Conv; public IntPtr AppData; }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ConvDelegate(int numMsg, IntPtr msg, IntPtr resp, IntPtr appData);

    [DllImport("libpam.so.0")]
    private static extern int pam_start(string service, string user, ref PamConv conv, out IntPtr handle);
    [DllImport("libpam.so.0")]
    private static extern int pam_authenticate(IntPtr handle, int flags);
    [DllImport("libpam.so.0")]
    private static extern int pam_end(IntPtr handle, int status);
    [DllImport("libc.so.6")]
    private static extern IntPtr calloc(UIntPtr count, UIntPtr size);
    [DllImport("libc.so.6", EntryPoint = "strdup")]
    private static extern IntPtr StrDup([MarshalAs(UnmanagedType.LPUTF8Str)] string s);

    [ThreadStatic] private static string? _password;
    private static readonly ConvDelegate ConvFn = Conversation;

    // PAM asks for a password; we answer with the one the user typed
    private static int Conversation(int numMsg, IntPtr msg, IntPtr resp, IntPtr appData)
    {
        const int PAM_CONV_ERR = 19;
        if (numMsg <= 0) return PAM_CONV_ERR;

        int respSize = Marshal.SizeOf<PamResponse>();
        IntPtr arr = calloc((UIntPtr)(uint)numMsg, (UIntPtr)(uint)respSize);
        if (arr == IntPtr.Zero) return PAM_CONV_ERR;

        for (int i = 0; i < numMsg; i++)
        {
            IntPtr msgPtr = Marshal.ReadIntPtr(msg, i * IntPtr.Size);
            var m = Marshal.PtrToStructure<PamMessage>(msgPtr);
            if (m.MsgStyle == 1 || m.MsgStyle == 2)            // password / text prompt
                Marshal.WriteIntPtr(arr, i * respSize, StrDup(_password ?? ""));
        }
        Marshal.WriteIntPtr(resp, arr);
        return 0;
    }

    public static bool Check(string user, string password)
    {
        _password = password;
        IntPtr handle = IntPtr.Zero;
        try
        {
            var conv = new PamConv { Conv = Marshal.GetFunctionPointerForDelegate(ConvFn), AppData = IntPtr.Zero };
            if (pam_start("login", user, ref conv, out handle) != 0) return false;
            return pam_authenticate(handle, 0) == 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PAM ERROR] {ex.Message}");
            return false;
        }
        finally
        {
            if (handle != IntPtr.Zero) pam_end(handle, 0);
            _password = null;
        }
    }
}