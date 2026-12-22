"""Prototype: launch a Windows AppContainer process and capture host-side evidence.

This is deliberately not a production TrustLevel backend yet. It maps no
TrustLevel onto AppContainer and never enables network capabilities.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import subprocess
import socket
import time
import uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path

if os.name != "nt":
    raise SystemExit("This prototype must run under native Windows Python.")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
ole32 = ctypes.WinDLL("ole32", use_last_error=True)

DWORD, BOOL, HANDLE, LPVOID = wintypes.DWORD, wintypes.BOOL, wintypes.HANDLE, wintypes.LPVOID
SIZE_T = ctypes.c_size_t
HRESULT = ctypes.c_long
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
WAIT_OBJECT_0, WAIT_TIMEOUT = 0, 258
ERROR_ALREADY_EXISTS = 183
TOKEN_QUERY, TOKEN_IS_APP_CONTAINER, TOKEN_APP_CONTAINER_SID = 0x0008, 29, 31
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION = 15
JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x1
JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x4
GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
FILE_SHARE_READ, FILE_SHARE_WRITE = 1, 2
OPEN_EXISTING, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL = 3, 2, 0x80


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [("AppContainerSid", LPVOID), ("Capabilities", LPVOID),
                ("CapabilityCount", DWORD), ("Reserved", DWORD)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", DWORD), ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD),
                ("dwYSize", DWORD), ("dwXCountChars", DWORD),
                ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
                ("dwFlags", DWORD), ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD), ("lpReserved2", LPVOID),
                ("hStdInput", HANDLE), ("hStdOutput", HANDLE), ("hStdError", HANDLE)]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", LPVOID)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                ("dwProcessId", DWORD), ("dwThreadId", DWORD)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", LPVOID),
                ("bInheritHandle", BOOL)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", DWORD),
                ("MinimumWorkingSetSize", SIZE_T), ("MaximumWorkingSetSize", SIZE_T),
                ("ActiveProcessLimit", DWORD), ("Affinity", SIZE_T),
                ("PriorityClass", DWORD), ("SchedulingClass", DWORD)]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS), ("ProcessMemoryLimit", SIZE_T),
                ("JobMemoryLimit", SIZE_T), ("PeakProcessMemoryUsed", SIZE_T),
                ("PeakJobMemoryUsed", SIZE_T)]


class JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
    _fields_ = [("ControlFlags", DWORD), ("CpuRate", DWORD)]


class TOKEN_APPCONTAINER_INFORMATION(ctypes.Structure):
    _fields_ = [("TokenAppContainer", LPVOID)]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", DWORD), ("TotalProcesses", DWORD),
                ("ActiveProcesses", DWORD), ("TotalTerminatedProcesses", DWORD)]



# Explicit prototypes avoid ctypes' default int conversions on 64-bit Windows.

userenv.CreateAppContainerProfile.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
    wintypes.LPCWSTR, LPVOID, DWORD, ctypes.POINTER(LPVOID)]
userenv.CreateAppContainerProfile.restype = HRESULT
userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [wintypes.LPCWSTR,
    ctypes.POINTER(LPVOID)]
userenv.DeriveAppContainerSidFromAppContainerName.restype = HRESULT
userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
userenv.DeleteAppContainerProfile.restype = HRESULT
userenv.GetAppContainerFolderPath.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPWSTR)]
userenv.GetAppContainerFolderPath.restype = HRESULT
advapi32.ConvertSidToStringSidW.argtypes = [LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = BOOL
advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
advapi32.OpenProcessToken.restype = BOOL
advapi32.FreeSid.argtypes = [LPVOID]
advapi32.FreeSid.restype = LPVOID
advapi32.GetTokenInformation.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD,
    ctypes.POINTER(DWORD)]
advapi32.GetTokenInformation.restype = BOOL
kernel32.LocalFree.argtypes = [LPVOID]
kernel32.LocalFree.restype = LPVOID
kernel32.CreateJobObjectW.argtypes = [LPVOID, wintypes.LPCWSTR]
kernel32.CreateJobObjectW.restype = HANDLE
kernel32.SetInformationJobObject.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD]
kernel32.SetInformationJobObject.restype = BOOL
kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
kernel32.AssignProcessToJobObject.restype = BOOL
kernel32.TerminateJobObject.argtypes = [HANDLE, DWORD]
kernel32.TerminateJobObject.restype = BOOL
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, DWORD, DWORD, LPVOID, DWORD, DWORD, HANDLE]
kernel32.CreateFileW.restype = HANDLE
kernel32.InitializeProcThreadAttributeList.argtypes = [LPVOID, DWORD, DWORD,
    ctypes.POINTER(SIZE_T)]
kernel32.InitializeProcThreadAttributeList.restype = BOOL
kernel32.UpdateProcThreadAttribute.argtypes = [LPVOID, DWORD, SIZE_T, LPVOID,
    SIZE_T, LPVOID, ctypes.POINTER(SIZE_T)]
kernel32.UpdateProcThreadAttribute.restype = BOOL
kernel32.DeleteProcThreadAttributeList.argtypes = [LPVOID]
kernel32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, LPVOID, LPVOID,
    BOOL, DWORD, LPVOID, wintypes.LPCWSTR, LPVOID, ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.CreateProcessW.restype = BOOL
kernel32.ResumeThread.argtypes = [HANDLE]
kernel32.ResumeThread.restype = DWORD
kernel32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
kernel32.WaitForSingleObject.restype = DWORD
kernel32.GetExitCodeProcess.argtypes = [HANDLE, ctypes.POINTER(DWORD)]
kernel32.GetExitCodeProcess.restype = BOOL
kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.CloseHandle.restype = BOOL
kernel32.QueryInformationJobObject.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD, ctypes.POINTER(DWORD)]
kernel32.QueryInformationJobObject.restype = BOOL
kernel32.TerminateProcess.argtypes = [HANDLE, DWORD]
kernel32.TerminateProcess.restype = BOOL
ole32.CoTaskMemFree.argtypes = [LPVOID]
ole32.CoTaskMemFree.restype = None


def fail(where: str) -> OSError:
    return ctypes.WinError(ctypes.get_last_error(), where)


def check(ok: int, where: str) -> None:
    if not ok:
        raise fail(where)


def sid_string(sid: LPVOID) -> str:
    value = wintypes.LPWSTR()
    check(advapi32.ConvertSidToStringSidW(sid, ctypes.byref(value)), "ConvertSidToStringSidW")
    try:
        return value.value
    finally:
        kernel32.LocalFree(ctypes.cast(value, LPVOID))


def create_profile(name: str) -> tuple[LPVOID, str]:
    sid = LPVOID()
    hr = userenv.CreateAppContainerProfile(name, name,
        "naZelo AppContainer isolation prototype", None, 0, ctypes.byref(sid))
    if (hr & 0xFFFFFFFF) == (0x80070000 | ERROR_ALREADY_EXISTS):
        hr = userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))
    if hr < 0:
        raise OSError(f"AppContainer profile creation failed: HRESULT 0x{hr & 0xFFFFFFFF:08X}")
    return sid, sid_string(sid)


def remove_profile(name: str, sid: LPVOID) -> str | None:
    try:
        hr = userenv.DeleteAppContainerProfile(name)
        if hr < 0 and (hr & 0xFFFF) != 2:
            return f"DeleteAppContainerProfile HRESULT 0x{hr & 0xFFFFFFFF:08X}"
        return None
    finally:
        if sid:
            advapi32.FreeSid(sid)


def ensure_not_reparse(path: Path) -> None:
    attributes = path.lstat().st_file_attributes
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"refusing reparse point in an ACL target: {path}")


def grant(path: Path, sid: str, rights: str | None) -> None:
    if rights:
        ensure_not_reparse(path)
        inheritance = "(OI)(CI)" if path.is_dir() else ""
        args = ["icacls.exe", str(path), "/grant", f"*{sid}:{inheritance}({rights})", "/L"]
    else:
        # /L makes a reparse point a leaf: never edit the target's ACL.
        args = ["icacls.exe", str(path), "/remove:g", f"*{sid}", "/L"]
    result = subprocess.run(args, capture_output=True, check=False)
    if result.returncode:
        detail = (result.stdout + result.stderr)[-1500:].decode("utf-8", "replace")
        raise RuntimeError(f"icacls failed for {path}: {detail}")


def remove_sid_tree(root: Path, sid: str) -> list[str]:
    """Remove this run's SID from a tree without following reparse points."""
    targets: list[Path] = []
    pending = [root]
    errors: list[str] = []
    while pending:
        current = pending.pop()
        targets.append(current)
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    child = Path(entry.path)
                    targets.append(child)
                    try:
                        attrs = entry.stat(follow_symlinks=False).st_file_attributes
                        if not attrs & FILE_ATTRIBUTE_REPARSE_POINT and entry.is_dir(follow_symlinks=False):
                            pending.append(child)
                    except OSError as exc:
                        errors.append(f"cannot inspect {child}: {exc}")
        except OSError as exc:
            errors.append(f"cannot enumerate {current}: {exc}")
    for path in reversed(targets):
        if not os.path.lexists(path):
            continue
        try:
            grant(path, sid, None)
        except Exception as exc:
            errors.append(f"cannot remove SID from {path}: {exc}")
    return errors

def environment(output: Path, local_data: Path, app_temp: Path) -> ctypes.Array:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    values = {"SystemRoot": root, "WINDIR": root,
              "PATH": str(Path(root) / "System32"), "LOCALAPPDATA": str(local_data),
              "TEMP": str(app_temp), "TMP": str(app_temp),
              "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
    return ctypes.create_unicode_buffer("\0".join(f"{k}={v}" for k, v in sorted(values.items())) + "\0\0")


def appcontainer_local_data(sid_text: str) -> Path:
    value = wintypes.LPWSTR()
    hr = userenv.GetAppContainerFolderPath(sid_text, ctypes.byref(value))
    if hr < 0:
        raise OSError(f"GetAppContainerFolderPath HRESULT 0x{hr & 0xFFFFFFFF:08X}")
    try:
        return Path(value.value)
    finally:
        ole32.CoTaskMemFree(ctypes.cast(value, LPVOID))


def token_matches(process: HANDLE, expected_sid: str) -> bool:
    token = HANDLE()
    check(advapi32.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)), "OpenProcessToken")
    try:
        is_app = DWORD()
        size = DWORD()
        check(advapi32.GetTokenInformation(token, TOKEN_IS_APP_CONTAINER,
            ctypes.byref(is_app), ctypes.sizeof(is_app), ctypes.byref(size)), "TokenIsAppContainer")
        if not is_app.value:
            return False
        size = DWORD()
        advapi32.GetTokenInformation(token, TOKEN_APP_CONTAINER_SID, None, 0, ctypes.byref(size))
        if not size.value:
            raise fail("TokenAppContainerSid size")
        data = ctypes.create_string_buffer(size.value)
        check(advapi32.GetTokenInformation(token, TOKEN_APP_CONTAINER_SID, data,
            size.value, ctypes.byref(size)), "TokenAppContainerSid")
        info = ctypes.cast(data, ctypes.POINTER(TOKEN_APPCONTAINER_INFORMATION)).contents
        return sid_string(info.TokenAppContainer) == expected_sid
    finally:
        kernel32.CloseHandle(token)


def active_job_processes(job: HANDLE) -> int:
    info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
    returned = DWORD()
    check(kernel32.QueryInformationJobObject(job, JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
        ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(returned)),
        "QueryInformationJobObject(accounting)")
    return info.ActiveProcesses


def wait_job_empty(job: HANDLE, deadline: float) -> bool:
    while True:
        if active_job_processes(job) == 0:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.05, remaining))


def launch(read_root: Path, output: Path, run_id: str, trust: str,
           memory_mib: int, cpu_percent: int, timeout: int) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}", run_id):
        raise ValueError("run_id must use 1..128 safe characters")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", trust):
        raise ValueError("trust level must be an uppercase enum-style name")
    read_root, output = read_root.resolve(), output.resolve()
    worker, payload = read_root / "worker.exe", read_root / "payload.dll"
    if not read_root.is_dir() or not worker.is_file() or not payload.is_file():
        raise FileNotFoundError("read-root must contain worker.exe and payload.dll")
    if read_root == output or read_root in output.parents or output in read_root.parents:
        raise ValueError("read-root and output-dir must be disjoint")
    if memory_mib < 64 or not 1 <= cpu_percent <= 100 or not 1 <= timeout <= 30 * 24 * 3600:
        raise ValueError("memory must be >=64 MiB, CPU 1..100%, timeout 1s..30 days")
    ensure_not_reparse(read_root)
    ensure_not_reparse(worker)
    ensure_not_reparse(payload)
    output.mkdir(parents=True, exist_ok=True)
    ensure_not_reparse(output)
    if any(output.iterdir()):
        raise ValueError("output-dir must be empty so the process receives no prior files")

    profile = "nazelo-" + uuid.uuid4().hex
    sid = None
    grants: list[Path] = []
    job = process = thread = stdin_handle = log_handle = None
    probe_listener = None
    attr_list = None
    attr_initialized = False
    assigned = False
    result = {
        "run_id": run_id,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "backend": "windows_appcontainer_prototype",
        "status": "starting",
        "trust_level_requested": trust,
        "trust_level_effective": None,
        "trust_level_mapping": "unapproved",
        "appcontainer_token_confirmed": False,
        "capabilities": [],
        "egress_policy": {"requested": "deny_all",
            "declared_appcontainer_capabilities": [],
            "verification_scope": "single host-loopback listener probe only",
            "pimatika_permit": "not supplied to this prototype"},
        "filesystem": {"read_only_root": str(read_root), "writable_root": str(output),
            "other_paths": "AppContainer-private Temp is an additional write grant"},
        "quotas": {"cpu_hard_cap_percent": cpu_percent,
            "job_memory_bytes": memory_mib * 1024 * 1024,
            "wall_clock_seconds": timeout, "deadline_scope": "entire Job Object process tree",
            "disk_bytes": None, "disk_limit_status": "not enforced by this prototype"},
        "job_object": {"kill_on_job_close": False, "assigned_before_resume": False,
            "empty_before_acl_cleanup": False},
        "process_exit_code": None, "timed_out": False,
    }
    evidence = output.parent / (run_id + ".evidence.json")
    if evidence.exists():
        raise ValueError(f"run_id already has evidence: {evidence}")

    try:
        sid, sid_text = create_profile(profile)
        result["appcontainer_sid"] = sid_text
        acl_targets = ((read_root, "RX"), (worker, "RX"), (payload, "RX"), (output, "M"))
        for path, rights in acl_targets:
            grants.append(path)  # Register before icacls so partial ACL changes can be rolled back.
            grant(path, sid_text, rights)
        local_data = appcontainer_local_data(sid_text)
        ensure_not_reparse(local_data)
        grants.append(local_data)  # Audit all AppContainer-private state on cleanup.
        result["filesystem"]["appcontainer_profile_root"] = str(local_data)
        app_temp = local_data / "Temp"
        app_temp.mkdir(parents=True, exist_ok=True)
        ensure_not_reparse(app_temp)
        grants.append(app_temp)
        grant(app_temp, sid_text, "M")
        result["filesystem"]["appcontainer_private_temp"] = str(app_temp)

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise fail("CreateJobObjectW")
        limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY
        limits.JobMemoryLimit = memory_mib * 1024 * 1024
        check(kernel32.SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits), ctypes.sizeof(limits)), "Job memory/kill limits")
        cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            cpu_percent * 100)
        check(kernel32.SetInformationJobObject(job, JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
            ctypes.byref(cpu), ctypes.sizeof(cpu)), "Job CPU hard cap")
        result["job_object"]["kill_on_job_close"] = True

        security = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
        stdin_handle = kernel32.CreateFileW("NUL", GENERIC_READ, 3, ctypes.byref(security),
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
        log_handle = kernel32.CreateFileW(str(output / "worker.log"), GENERIC_WRITE,
            FILE_SHARE_READ, ctypes.byref(security), CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, None)
        invalid = wintypes.HANDLE(-1).value
        if stdin_handle == invalid or log_handle == invalid:
            raise fail("CreateFileW for child standard handles")

        required = SIZE_T()
        kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(required))
        if not required.value:
            raise fail("InitializeProcThreadAttributeList size")
        attr_mem = ctypes.create_string_buffer(required.value)
        attr_list = ctypes.cast(attr_mem, LPVOID)
        check(kernel32.InitializeProcThreadAttributeList(attr_list, 2, 0,
            ctypes.byref(required)), "InitializeProcThreadAttributeList")
        attr_initialized = True
        handles = (HANDLE * 2)(stdin_handle, log_handle)
        check(kernel32.UpdateProcThreadAttribute(attr_list, 0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, ctypes.cast(handles, LPVOID),
            ctypes.sizeof(handles), None, None), "UpdateProcThreadAttribute(handle list)")
        capabilities = SECURITY_CAPABILITIES(sid, None, 0, 0)
        check(kernel32.UpdateProcThreadAttribute(attr_list, 0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.cast(ctypes.byref(capabilities), LPVOID), ctypes.sizeof(capabilities),
            None, None), "UpdateProcThreadAttribute(security capabilities)")

        probe_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_listener.bind(("127.0.0.1", 0))
        probe_listener.listen(1)
        probe_listener.setblocking(False)
        probe_port = probe_listener.getsockname()[1]
        result["network_probe"] = {"target": "host loopback listener",
            "host_listener_accepted": False, "worker_report": "unavailable"}
        startup = STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        startup.StartupInfo.hStdInput = stdin_handle
        startup.StartupInfo.hStdOutput = log_handle
        startup.StartupInfo.hStdError = log_handle
        startup.lpAttributeList = attr_list
        command = [str(worker), "--dll", str(payload), "--output",
            str(output / "payload-output.txt"), "--denied",
            str(read_root / "unauthorized-write.txt"), "--port", str(probe_port)]
        cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
        env = environment(output, local_data, app_temp)
        info = PROCESS_INFORMATION()
        flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
        check(kernel32.CreateProcessW(str(worker), cmdline, None, None, True, flags,
            ctypes.cast(env, LPVOID), str(read_root), ctypes.byref(startup.StartupInfo),
            ctypes.byref(info)), "CreateProcessW(AppContainer)")
        process, thread = info.hProcess, info.hThread
        if not token_matches(process, sid_text):
            raise RuntimeError("child token did not confirm the requested AppContainer SID")
        result["appcontainer_token_confirmed"] = True
        check(kernel32.AssignProcessToJobObject(job, process), "AssignProcessToJobObject")
        assigned = True
        result["job_object"]["assigned_before_resume"] = True
        deadline = time.monotonic() + timeout
        if kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            raise fail("ResumeThread")

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result["timed_out"] = True
                check(kernel32.TerminateJobObject(job, 124), "TerminateJobObject(timeout)")
                break
            wait_ms = min(100, max(1, int(remaining * 1000)))
            wait_state = kernel32.WaitForSingleObject(process, wait_ms)
            if wait_state not in (WAIT_OBJECT_0, WAIT_TIMEOUT):
                raise fail("WaitForSingleObject(process)")
            if active_job_processes(job) == 0:
                break
            if wait_state == WAIT_OBJECT_0:
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

        if result["timed_out"]:
            result["job_object"]["empty_before_acl_cleanup"] = wait_job_empty(
                job, time.monotonic() + 5.0)
        else:
            result["job_object"]["empty_before_acl_cleanup"] = active_job_processes(job) == 0
        exit_code = DWORD()
        check(kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code)), "GetExitCodeProcess")
        result["process_exit_code"] = exit_code.value
        try:
            connection, _ = probe_listener.accept()
            result["network_probe"]["host_listener_accepted"] = True
            connection.close()
        except BlockingIOError:
            pass
        try:
            worker_log = (output / "worker.log").read_text(encoding="utf-8", errors="replace")
            match = re.search(r"network_blocked=(\d+) network_error=(\d+)", worker_log)
            if match:
                result["network_probe"]["worker_report"] = {
                    "blocked": match.group(1) == "1", "winsock_error": int(match.group(2))}
        except OSError:
            pass
    except Exception as exc:
        result["failure"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        if assigned and job:
            try:
                if active_job_processes(job) > 0:
                    kernel32.TerminateJobObject(job, 1)
                    empty = wait_job_empty(job, time.monotonic() + 5.0)
                    result["job_object"]["empty_before_acl_cleanup"] = empty
                    if not empty:
                        result.setdefault("cleanup_errors", []).append(
                            "Job Object still had active processes after termination")
            except Exception as exc:
                result.setdefault("cleanup_errors", []).append(f"Job Object cleanup: {exc}")
        elif process and not assigned:
            kernel32.TerminateProcess(process, 1)
            kernel32.WaitForSingleObject(process, 5000)
        if attr_initialized:
            kernel32.DeleteProcThreadAttributeList(attr_list)
        if thread:
            kernel32.CloseHandle(thread)
        if process:
            kernel32.CloseHandle(process)
        if job:
            kernel32.CloseHandle(job)
        if stdin_handle:
            kernel32.CloseHandle(stdin_handle)
        if log_handle:
            kernel32.CloseHandle(log_handle)
        if probe_listener:
            probe_listener.close()
        if sid:
            for path in reversed(grants):
                if not os.path.lexists(path):
                    continue
                try:
                    attrs = path.lstat().st_file_attributes
                    if not attrs & FILE_ATTRIBUTE_REPARSE_POINT and path.is_dir():
                        for cleanup_error in remove_sid_tree(path, result["appcontainer_sid"]):
                            result.setdefault("cleanup_errors", []).append(cleanup_error)
                    else:
                        grant(path, result["appcontainer_sid"], None)
                except Exception as exc:
                    result.setdefault("cleanup_errors", []).append(f"ACL cleanup for {path}: {exc}")
            remove_error = remove_profile(profile, sid)
            if remove_error:
                result.setdefault("cleanup_errors", []).append(remove_error)

    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    result["evidence_class"] = "prototype_host_observation"
    if result.get("cleanup_errors"):
        result["status"] = "failed_cleanup"
    elif result.get("failure"):
        result["status"] = "refused"
    elif result["timed_out"]:
        result["status"] = "timed_out"
    elif result["process_exit_code"] == 0 and result["job_object"]["empty_before_acl_cleanup"]:
        result["status"] = "completed"
    else:
        result["status"] = "failed"
    evidence.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    result["evidence_path"] = str(evidence)
    return result

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read-root", type=Path, required=True,
        help="fixture folder containing worker.exe and payload.dll; granted RX")
    parser.add_argument("--output-dir", type=Path, required=True,
        help="separate directory granted Modify")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--trust-requested", default="CONTAINED")
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--cpu-percent", type=int, default=20)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    args = parser.parse_args()
    result = launch(args.read_root, args.output_dir, args.run_id or uuid.uuid4().hex,
        args.trust_requested, args.memory_mib, args.cpu_percent, args.timeout_seconds)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "completed" and not result.get("cleanup_errors") else 1


if __name__ == "__main__":
    raise SystemExit(main())
