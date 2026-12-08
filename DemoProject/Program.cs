using System.Diagnostics;
using System.Net;
using System.Net.Mail;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:5000");
var app = builder.Build();
// Requests from any device other than the laptop get the phone page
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
string stage = "Locked";               // Locked, OtpPending, Unlocked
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
string logPath = Path.Combine(app.Environment.ContentRootPath, "login_log.txt");

bool IsLocal(HttpContext c) =>
    c.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip);

// Appends one line to login_log.txt
void Log(string ev, string details = "")
{
    try
    {
        string line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] SESSION={sessionId} USER={sessionUser} EVENT={ev} {details}".TrimEnd();
        lock (logGate) File.AppendAllText(logPath, line + Environment.NewLine);
    }
    catch { /* login must keep working even if logging fails */ }
}

// Logout: write to the log and lock again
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
        if (n.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
        var p = n.GetIPProperties();
        if (p.GatewayAddresses.Count == 0) continue;
        foreach (var a in p.UnicastAddresses)
            if (a.Address.AddressFamily == AddressFamily.InterNetwork)
                return a.Address.ToString();
    }
    return null;
}

bool CheckPassword(string user, string pass)
{
    if (string.IsNullOrEmpty(pass) || !OperatingSystem.IsWindows()) return false;
    bool ok = WinAuth.LogonUser(user, Environment.MachineName, pass, 3, 0, out var h);
    if (ok) WinAuth.CloseHandle(h);
    return ok;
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

app.MapGet("/api/user", () => new { name = Environment.UserName });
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
    return Results.Json(VerifyOtp(b.code, "Laptop popup"));
});

// OTP from the phone (only the phone whose link is still valid)
app.MapPost("/api/phone/otp", (PhoneOtpBody b) =>
{
    lock (gate)
    {
        if (phoneToken == "" || b.token != phoneToken || DateTime.UtcNow > tokenExpiry)
            return Results.Json(new Result(false, "The link has expired. Generate a new link on the laptop."));
    }
    return Results.Json(VerifyOtp(b.code, "Phone page"));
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
    Logout("Server stopped");
    // Also close the OTP popup app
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

// The lock window opens as soon as the server starts (login now happens in it, not in the browser)
app.Lifetime.ApplicationStarted.Register(() => StartPopup());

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