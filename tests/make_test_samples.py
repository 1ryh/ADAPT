"""Create (and clean up after) benign test samples for exercising ADAPT.

Usage::

    python tests/make_test_samples.py                 # create samples in %TEMP%\\adapt_test_samples
    python tests/make_test_samples.py --out samples   # ... or in another folder
    python tests/make_test_samples.py --cleanup       # undo everything the samples did
    python tests/make_test_samples.py --verify        # exit code 1 if artefacts are left

The samples are harmless, but they behave in ways ADAPT is built to detect.
Everything they create carries the marker ``ADAPTTest``, which makes cleanup
easy to verify. Each sample does the following:

* creates a named mutex (``ADAPTTest_Mutex_*``)
* sets ``HKCU\\...\\CurrentVersion\\Run\\ADAPTTestSample`` to notepad.exe (it is
  never started) and writes ``HKCU\\Software\\ADAPTTest``
* writes ``%TEMP%\\ADAPTTest_*`` files, including a small .cmd payload that
  it then runs
* runs an encoded PowerShell command that only prints text
* runs ``whoami`` (discovery)
* resolves ``example.com`` and a non-existent ``adapttest-beacon.example.net``,
  then sends HTTP and HTTPS requests to example.com with the user agent
  ``ADAPTTest-Agent/1.0``

Three samples are written:

* ``ADAPTTestSample.exe``: a small .NET PE, compiled with the C# compiler that
  ships with Windows (``csc.exe`` from .NET Framework 4.x)
* ``ADAPTTestSample.ps1``: PowerShell
* ``ADAPTTestSample.bat``: batch
"""

from __future__ import annotations

import argparse
import base64
import glob
import os
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path

MARKER = "ADAPTTest"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "ADAPTTestSample"
CONFIG_KEY = r"Software\ADAPTTest"
#: keys where Windows itself records the sample's Run entry (Explorer's "new startup app" notification
#: writes RunNotification\StartupTNoti<value name>; Task Manager writes StartupApproved\Run\<value name>)
MARKER_VALUE_KEYS = (r"Software\Microsoft\Windows\CurrentVersion\RunNotification",
                     r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")
NOTEPAD = r"C:\Windows\System32\notepad.exe"
USER_AGENT = "ADAPTTest-Agent/1.0"


def _encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


CSHARP_SOURCE = r'''
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Text;
using System.Threading;
using Microsoft.Win32;

[assembly: AssemblyTitle("ADAPT benign test sample")]
[assembly: AssemblyDescription("Harmless sample used to exercise the ADAPT analysis pipeline")]
[assembly: AssemblyCompany("CNIT 581 Project")]
[assembly: AssemblyProduct("ADAPTTest")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace ADAPTTest
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            bool created;
            using (Mutex mutex = new Mutex(true, "ADAPTTest_Mutex_5f1c", out created))
            {
                if (!created) { return 1; }
                string temp = Path.GetTempPath();
                string payload = Path.Combine(temp, "ADAPTTest_payload.cmd");

                Step("registry", delegate {
                    using (RegistryKey run = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                    {
                        run.SetValue("ADAPTTestSample", @"C:\Windows\System32\notepad.exe");
                    }
                    using (RegistryKey cfg = Registry.CurrentUser.CreateSubKey(@"Software\ADAPTTest"))
                    {
                        cfg.SetValue("InstallId", Guid.NewGuid().ToString("N"));
                        cfg.SetValue("Campaign", "cnit581-demo");
                    }
                });
                Step("files", delegate {
                    File.WriteAllText(Path.Combine(temp, "ADAPTTest_config.dat"),
                        "server=http://example.com/adapt-test/beacon\r\ninterval=60\r\n");
                    File.WriteAllText(payload,
                        "@echo off\r\necho ADAPTTest payload executed > \"%TEMP%\\ADAPTTest_payload_ran.txt\"\r\n");
                });
                Step("payload", delegate { Run("cmd.exe", "/c \"" + payload + "\""); });
                Step("discovery", delegate { Run("whoami.exe", "/all"); });
                Step("powershell", delegate {
                    string script = "Write-Output 'ADAPTTest encoded command'; $env:COMPUTERNAME | Out-Null";
                    string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
                    Run("powershell.exe", "-NoProfile -NonInteractive -EncodedCommand " + enc);
                });
                Step("dns", delegate {
                    try { Dns.GetHostAddresses("adapttest-beacon.example.net"); } catch (Exception) { }
                    Dns.GetHostAddresses("example.com");
                });
                Step("http", delegate {
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                    Get("http://example.com/adapt-test/beacon?id=" + Environment.MachineName.GetHashCode().ToString("x8"));
                    Get("https://example.com/");
                });
                Thread.Sleep(3000);
            }
            return 0;
        }

        private static void Get(string url)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.UserAgent = "ADAPTTest-Agent/1.0";
            req.Timeout = 10000;
            try { using (WebResponse resp = req.GetResponse()) { } } catch (WebException) { }
        }

        private static void Step(string name, Action action)
        {
            try { action(); Console.WriteLine("[ADAPTTest] " + name + " ok"); }
            catch (Exception ex) { Console.WriteLine("[ADAPTTest] " + name + " failed: " + ex.Message); }
        }

        private static void Run(string file, string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, arguments);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            using (Process p = Process.Start(psi)) { p.WaitForExit(15000); }
        }
    }
}
'''

PS1_SOURCE = r"""# ADAPT benign test sample (PowerShell). Everything it creates is named ADAPTTest*.
# Remove the artefacts with:  python tests\make_test_samples.py --cleanup
$ErrorActionPreference = 'SilentlyContinue'
$mutex = New-Object System.Threading.Mutex($false, 'ADAPTTest_Mutex_ps1')

$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
Set-ItemProperty -Path $run -Name 'ADAPTTestSample' -Value 'C:\Windows\System32\notepad.exe'
New-Item -Path 'HKCU:\Software\ADAPTTest' -Force | Out-Null
Set-ItemProperty -Path 'HKCU:\Software\ADAPTTest' -Name 'Campaign' -Value 'cnit581-demo-ps1'

$tmp = [IO.Path]::GetTempPath()
Set-Content -Path (Join-Path $tmp 'ADAPTTest_ps1_config.dat') -Value 'server=http://example.com/adapt-test/ps1'

$enc = '__ENCODED__'
Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoProfile -NonInteractive -EncodedCommand $enc" -WindowStyle Hidden -Wait

& whoami.exe /groups | Out-Null
try { [Net.Dns]::GetHostAddresses('adapttest-beacon.example.net') | Out-Null } catch { }
[Net.Dns]::GetHostAddresses('example.com') | Out-Null
try {
    Invoke-WebRequest -Uri 'http://example.com/adapt-test/ps1' -UserAgent 'ADAPTTest-Agent/1.0 (ps1)' -UseBasicParsing -TimeoutSec 10 | Out-Null
} catch { }
Start-Sleep -Seconds 2
$mutex.Dispose()
""".replace("__ENCODED__", _encoded("Write-Output 'ADAPTTest child process'"))

BAT_SOURCE = r"""@echo off
rem ADAPT benign test sample (batch). Everything it creates is named ADAPTTest*.
rem Remove the artefacts with:  python tests\make_test_samples.py --cleanup
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v ADAPTTestSample /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f >nul
reg add "HKCU\Software\ADAPTTest" /v Campaign /t REG_SZ /d cnit581-demo-bat /f >nul
echo server=http://example.com/adapt-test/bat> "%TEMP%\ADAPTTest_bat_config.dat"
powershell.exe -NoProfile -NonInteractive -EncodedCommand __ENCODED__
whoami /user >nul
nslookup example.com >nul 2>&1
curl.exe -s -m 10 -A "ADAPTTest-Agent/1.0 (bat)" http://example.com/adapt-test/bat -o nul
ping -n 3 127.0.0.1 >nul
""".replace("__ENCODED__", _encoded("Write-Output 'ADAPTTest from batch'"))

CLEANUP_PS1 = r"""# Removes every artefact created by the ADAPT benign test samples.
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'ADAPTTestSample' -ErrorAction SilentlyContinue
Remove-Item -Path 'HKCU:\Software\ADAPTTest' -Recurse -Force -ErrorAction SilentlyContinue
# entries Windows itself adds for the Run value (startup-app notification, Task Manager)
foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\RunNotification',
                   'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run')) {
    if (Test-Path $key) {
        (Get-Item $key).Property | Where-Object { $_ -like '*ADAPTTest*' } | ForEach-Object {
            Remove-ItemProperty -Path $key -Name $_ -ErrorAction SilentlyContinue
        }
    }
}
Get-ChildItem -Path $env:TEMP -Filter 'ADAPTTest_*' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Write-Host 'ADAPTTest artefacts removed.'
"""


def find_csc() -> str:
    windir = os.environ.get("WINDIR", r"C:\Windows")
    for framework in ("Framework64", "Framework"):
        hits = sorted(glob.glob(os.path.join(windir, "Microsoft.NET", framework, "v4*", "csc.exe")))
        if hits:
            return hits[-1]
    return ""


def create(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    ps1 = out_dir / "ADAPTTestSample.ps1"
    ps1.write_text(PS1_SOURCE, encoding="utf-8")
    created.append(ps1)

    bat = out_dir / "ADAPTTestSample.bat"
    bat.write_text(BAT_SOURCE.replace("\n", "\r\n"), encoding="ascii", newline="")
    created.append(bat)

    cleanup = out_dir / "cleanup_ADAPTTest.ps1"
    cleanup.write_text(CLEANUP_PS1, encoding="utf-8")

    csc = find_csc()
    if csc:
        src = out_dir / "ADAPTTestSample.cs"
        src.write_text(CSHARP_SOURCE, encoding="utf-8")
        exe = out_dir / "ADAPTTestSample.exe"
        proc = subprocess.run([csc, "/nologo", "/optimize+", "/target:winexe", "/platform:anycpu",
                               f"/out:{exe}", str(src)], capture_output=True, text=True)
        if proc.returncode == 0 and exe.exists():
            created.append(exe)
        else:
            print("csc.exe failed - .exe sample not created:\n" + proc.stdout + proc.stderr, file=sys.stderr)
    else:
        print("csc.exe (.NET Framework 4.x) not found - .exe sample not created", file=sys.stderr)
    return created


# ------------------------------------------------------------------ cleanup
def _marker_values(sub: str) -> list[str]:
    """Names of the values of ``HKCU\\<sub>`` that contain the marker."""
    names: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as key:
            index = 0
            while True:
                try:
                    name = winreg.EnumValue(key, index)[0]
                except OSError:
                    break
                if MARKER.lower() in name.lower():
                    names.append(name)
                index += 1
    except OSError:
        pass
    return names


def _leftovers() -> list[str]:
    found: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, RUN_VALUE)
            found.append(rf"HKCU\{RUN_KEY}\{RUN_VALUE}")
    except OSError:
        pass
    try:
        winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONFIG_KEY).Close()
        found.append(rf"HKCU\{CONFIG_KEY}")
    except OSError:
        pass
    for sub in MARKER_VALUE_KEYS:
        found += [rf"HKCU\{sub}\{name}" for name in _marker_values(sub)]
    found += sorted(glob.glob(os.path.join(tempfile.gettempdir(), f"{MARKER}_*")))
    return found


def _delete_tree(root, sub: str) -> None:
    try:
        with winreg.OpenKey(root, sub, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_tree(root, sub + "\\" + child)
        winreg.DeleteKey(root, sub)
    except FileNotFoundError:
        pass


def cleanup() -> list[str]:
    removed = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_VALUE)
            removed.append(rf"HKCU\{RUN_KEY}\{RUN_VALUE}")
    except OSError:
        pass
    before = _leftovers()
    _delete_tree(winreg.HKEY_CURRENT_USER, CONFIG_KEY)
    if rf"HKCU\{CONFIG_KEY}" in before:
        removed.append(rf"HKCU\{CONFIG_KEY}")
    for sub in MARKER_VALUE_KEYS:
        names = _marker_values(sub)
        if not names:
            continue
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_SET_VALUE) as key:
                for name in names:
                    try:
                        winreg.DeleteValue(key, name)
                        removed.append(rf"HKCU\{sub}\{name}")
                    except OSError as exc:
                        print(rf"could not remove HKCU\{sub}\{name}: {exc}", file=sys.stderr)
        except OSError as exc:
            print(rf"could not open HKCU\{sub}: {exc}", file=sys.stderr)
    for path in glob.glob(os.path.join(tempfile.gettempdir(), f"{MARKER}_*")):
        try:
            if os.path.isdir(path):
                import shutil

                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
            removed.append(path)
        except OSError as exc:
            print(f"could not remove {path}: {exc}", file=sys.stderr)
    return removed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default=os.path.join(tempfile.gettempdir(), "adapt_test_samples"),
                        help="output folder for the samples")
    parser.add_argument("--cleanup", action="store_true", help="remove all ADAPTTest artefacts")
    parser.add_argument("--verify", action="store_true", help="exit 1 if ADAPTTest artefacts remain")
    args = parser.parse_args(argv)

    if args.cleanup:
        for item in cleanup():
            print(f"removed {item}")
        left = _leftovers()
        print("clean" if not left else "left over: " + ", ".join(left))
        return 1 if left else 0
    if args.verify:
        left = _leftovers()
        for item in left:
            print(f"left over: {item}")
        return 1 if left else 0
    for path in create(Path(args.out)):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
