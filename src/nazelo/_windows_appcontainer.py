"""Win32 AppContainer launcher. Imported lazily on native Windows only."""
from __future__ import annotations

import ctypes
import os
import subprocess
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path

if os.name != "nt":
    raise ImportError("AppContainer requires native Windows Python")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
ole32 = ctypes.WinDLL("ole32", use_last_error=True)

DWORD, BOOL, HANDLE, LPVOID = wintypes.DWORD, wintypes.BOOL, wintypes.HANDLE, wintypes.LPVOID
SIZE_T = ctypes.c_size_t
HRESULT = ctypes.c_long
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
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


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", LPVOID), ("Attributes", DWORD)]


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
advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(LPVOID)]
advapi32.ConvertStringSidToSidW.restype = BOOL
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
kernel32.QueryInformationJobObject.argtypes = [
    HANDLE, ctypes.c_int, LPVOID, DWORD, ctypes.POINTER(DWORD)]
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
                        if (not attrs & FILE_ATTRIBUTE_REPARSE_POINT
                                and entry.is_dir(follow_symlinks=False)):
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
    block = "\0".join(f"{k}={v}" for k, v in sorted(values.items()))
    return ctypes.create_unicode_buffer(block + "\0\0")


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


kernel32.CreatePipe.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(HANDLE), LPVOID, DWORD]
kernel32.CreatePipe.restype = BOOL
kernel32.SetHandleInformation.argtypes = [HANDLE, DWORD, DWORD]
kernel32.SetHandleInformation.restype = BOOL
kernel32.ReadFile.argtypes = [HANDLE, LPVOID, DWORD, ctypes.POINTER(DWORD), LPVOID]
kernel32.ReadFile.restype = BOOL
kernel32.GetCurrentProcess.restype = HANDLE
advapi32.CreateRestrictedToken.argtypes = [HANDLE, DWORD, DWORD, LPVOID, DWORD,
                                         LPVOID, DWORD, LPVOID, ctypes.POINTER(HANDLE)]
advapi32.CreateRestrictedToken.restype = BOOL
advapi32.CreateProcessAsUserW.argtypes = [HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
    LPVOID, LPVOID, BOOL, DWORD, LPVOID, wintypes.LPCWSTR, LPVOID,
    ctypes.POINTER(PROCESS_INFORMATION)]
advapi32.CreateProcessAsUserW.restype = BOOL
kernel32.CreateMutexW.argtypes = [LPVOID, BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = HANDLE
kernel32.ReleaseMutex.argtypes = [HANDLE]
kernel32.ReleaseMutex.restype = BOOL
advapi32.GetSecurityInfo.argtypes = [HANDLE, DWORD, DWORD, LPVOID, LPVOID,
                                   ctypes.POINTER(LPVOID), LPVOID, ctypes.POINTER(LPVOID)]
advapi32.GetSecurityInfo.restype = DWORD
advapi32.SetSecurityInfo.argtypes = [HANDLE, DWORD, DWORD, LPVOID, LPVOID, LPVOID, LPVOID]
advapi32.SetSecurityInfo.restype = DWORD
advapi32.GetSecurityDescriptorControl.argtypes = [
    LPVOID, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(DWORD)]
advapi32.GetSecurityDescriptorControl.restype = BOOL


def _current_user_sid():
    token = HANDLE()
    check(advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                   ctypes.byref(token)), "Open user token")
    try:
        required = DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
        data = ctypes.create_string_buffer(required.value)
        check(advapi32.GetTokenInformation(token, 1, data, required.value,
                                           ctypes.byref(required)), "TokenUser")
        sid = ctypes.cast(data, ctypes.POINTER(LPVOID)).contents
        return sid_string(sid)
    finally:
        kernel32.CloseHandle(token)


def _capability_sid(name):
    api = ctypes.WinDLL("kernelbase", use_last_error=True).DeriveCapabilitySidsFromName
    array_type = ctypes.POINTER(LPVOID)
    api.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(array_type), ctypes.POINTER(DWORD),
                    ctypes.POINTER(array_type), ctypes.POINTER(DWORD)]
    api.restype = BOOL
    groups, capabilities = array_type(), array_type()
    group_count, count = DWORD(), DWORD()
    check(api(name, ctypes.byref(groups), ctypes.byref(group_count),
              ctypes.byref(capabilities), ctypes.byref(count)), "Derive capability SID")
    selected = None
    try:
        if count.value != 1:
            raise OSError("Expected one runtime capability SID")
        selected = capabilities[0]
        return LPVOID(selected)
    finally:
        for i in range(group_count.value):
            kernel32.LocalFree(groups[i])
        for i in range(count.value):
            if capabilities[i] != selected:
                kernel32.LocalFree(capabilities[i])
        kernel32.LocalFree(groups)
        kernel32.LocalFree(capabilities)


class _PinnedAcl:
    """Keep the original DACL and object alive until host permissions restore.

    No delete sharing: a granted root or pre-existing descendant cannot be
    renamed away while naZelo owns this handle. OPEN_REPARSE_POINT avoids
    following a replacement link. Runs serialize ACL mutation per host user.
    """
    def __init__(self, path):
        self.path = path
        self.descriptor = LPVOID()
        self.dacl = LPVOID()
        self.handle = kernel32.CreateFileW(str(path), 0x60000, 3, None, OPEN_EXISTING,
                                          0x02200000, None)
        if self.handle == HANDLE(-1).value:
            raise fail(f"Pin ACL target {path}")
        try:
            # Inspect the opened object itself rather than resolving its name.
            attributes = ctypes.create_string_buffer(8)
            kernel32.GetFileInformationByHandleEx.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD]
            kernel32.GetFileInformationByHandleEx.restype = BOOL
            check(kernel32.GetFileInformationByHandleEx(self.handle, 9, attributes, 8),
                  "Inspect pinned ACL target")
            if DWORD.from_buffer(attributes).value & FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"reparse ACL target refused: {path}")
            status = advapi32.GetSecurityInfo(self.handle, 1, 4, None, None,
                                              ctypes.byref(self.dacl), None,
                                              ctypes.byref(self.descriptor))
            if status:
                raise ctypes.WinError(status)
            self.control = wintypes.WORD()
            revision = DWORD()
            check(advapi32.GetSecurityDescriptorControl(self.descriptor,
                  ctypes.byref(self.control), ctypes.byref(revision)), "Read DACL protection")
        except BaseException:
            self.close()
            raise

    def restore(self):
        # A file atomically replaced during the run can remain delete-pending
        # only because this handle pins it. It has no name after handle close,
        # so there is no persistent ACL to restore. Directories stay pinned.
        standard = ctypes.create_string_buffer(24)
        check(kernel32.GetFileInformationByHandleEx(self.handle, 1, standard, 24),
              "Inspect ACL target deletion state")
        if standard.raw[20]:
            return
        protection = 0x80000000 if self.control.value & 0x1000 else 0x20000000
        status = advapi32.SetSecurityInfo(self.handle, 1, 4 | protection,
                                          None, None, self.dacl, None)
        if status:
            raise ctypes.WinError(status)

    def close(self):
        if self.descriptor:
            kernel32.LocalFree(self.descriptor)
            self.descriptor = LPVOID()
        if self.handle and self.handle != HANDLE(-1).value:
            kernel32.CloseHandle(self.handle)
            self.handle = None


def _tree(root):
    """Enumerate before granting; refuse links and hardlinks in host inputs."""
    pending = [root]
    result = []
    while pending:
        path = pending.pop()
        ensure_not_reparse(path)
        info = path.lstat()
        if not path.is_dir() and info.st_nlink > 1:
            raise ValueError(f"hardlinked ACL input is not supported: {path}")
        result.append(path)
        if path.is_dir():
            pending.extend(path.iterdir())
    return result


def run_appcontainer(command, *, cwd, env, read_paths, write_paths, timeout,
                     max_output_bytes, memory_max_bytes=0, cpu_millicores=0,
                     no_spawn=False, before_resume=None):
    """Run argv with WFP-denied networking in a bounded Job Object.

    All grants are removed after the job is observed empty. Cleanup failures
    are returned to the caller and invalidate execution success.
    """
    if memory_max_bytes < 0 or cpu_millicores < 0:
        raise ValueError("resource limits cannot be negative")
    # Job CPU rate is a fraction of all logical processors, not one core.
    cores = os.cpu_count() or 1
    if cpu_millicores and cpu_millicores * 10 < cores:
        raise ValueError("Requested CPU limit is below Windows Job Object rate resolution")
    cpu_rate = max(1, min(10000, cpu_millicores * 10 // cores)) if cpu_millicores else 2000
    memory = memory_max_bytes or 512 * 1024 * 1024
    targets = {}
    for root in write_paths:
        root = Path(root)
        if not root.is_dir() or any(root.iterdir()):
            raise PermissionError(
                "Native Windows write grants require a fresh empty output directory")
    for roots, rights in ((read_paths, "RX"), (write_paths, "M")):
        for root in roots:
            for path in _tree(Path(root)):
                targets[path] = rights
    profile = "nazelo-" + uuid.uuid4().hex
    sid = None
    runtime_capabilities = []
    granted = []
    handles = []
    job = process = thread = None
    network = None
    attr_list = None
    attr_initialized = False
    assigned = False
    safe_to_release_network = True
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    overflow = threading.Event()
    readers = []
    reader_errors = []
    cleanup_errors = []
    pinned_acls = []
    user_sid = _current_user_sid()
    mutex = kernel32.CreateMutexW(None, False, "Local\\naZeloAppContainerACL-" + user_sid)
    check(mutex, "Create ACL mutex")
    lock_result = kernel32.WaitForSingleObject(mutex, min(30000, int(timeout * 1000)))
    if lock_result not in (0, 0x80):  # WAIT_ABANDONED is owned, too.
        kernel32.CloseHandle(mutex)
        raise OSError("Native ACL scopes are busy; retry after the current run")
    result = {"exit_code": -1, "stdout": "", "stderr": "", "timed_out": False,
              "truncated": False, "cleanup_errors": cleanup_errors,
              "runtime": {"isolation": "appcontainer", "network": "deny_all",
                          "memory_max_bytes": memory, "cpu_rate": cpu_rate,
                          "process_spawn": "denied" if no_spawn else "job_contained",
                          "disk_limit_bytes": None}}
    try:
        sid, sid_text = create_profile(profile)
        result["runtime"]["appcontainer_sid"] = sid_text
        from nazelo._windows_wfp import DenyNetwork
        network = DenyNetwork(sid)
        result["runtime"]["wfp_filter_ids"] = list(network.ids)
        result["runtime"]["ambient_read_principal"] = "ALL RESTRICTED APPLICATION PACKAGES"
        result["runtime"]["existing_objects_pinned"] = True
        # Snapshot the whole input set before inheritance changes any child.
        for path in targets:
            pinned_acls.append(_PinnedAcl(path))
        for path, rights in targets.items():
            granted.append(path)
            # AppContainer checks both user and package rights. An elevated
            # parent's Administrators ACE is disabled in the child's token.
            grant(path, user_sid, rights)
            grant(path, sid_text, rights)
        local_data = appcontainer_local_data(sid_text)
        ensure_not_reparse(local_data)
        granted.append(local_data)
        app_temp = local_data / "Temp"
        app_temp.mkdir(parents=True, exist_ok=True)
        grant(app_temp, sid_text, "M")
        result["runtime"]["private_storage"] = str(local_data)

        job = kernel32.CreateJobObjectW(None, None)
        check(job, "CreateJobObjectW")
        handles.append(job)
        limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY)
        if no_spawn:
            limits.BasicLimitInformation.LimitFlags |= 0x8  # ACTIVE_PROCESS
            limits.BasicLimitInformation.ActiveProcessLimit = 1
        limits.JobMemoryLimit = memory
        check(kernel32.SetInformationJobObject(
            job, 9, ctypes.byref(limits), ctypes.sizeof(limits)), "Set job limits")
        cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(5, cpu_rate)
        check(kernel32.SetInformationJobObject(
            job, 15, ctypes.byref(cpu), ctypes.sizeof(cpu)), "Set CPU hard cap")
        security = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
        stdin_handle = kernel32.CreateFileW("NUL", GENERIC_READ, 3, ctypes.byref(security),
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
        if stdin_handle == HANDLE(-1).value:
            raise fail("Open NUL")
        handles.append(stdin_handle)
        inherited = [stdin_handle]

        def drain(name, handle):
            chunk = ctypes.create_string_buffer(8192)
            size = DWORD()
            while True:
                ok = kernel32.ReadFile(handle, chunk, len(chunk), ctypes.byref(size), None)
                if not ok:
                    error = ctypes.get_last_error()
                    if error != 109:  # ERROR_BROKEN_PIPE
                        reader_errors.append(f"{name} ReadFile error {error}")
                    break
                if not size.value:
                    break
                room = max(0, max_output_bytes - len(buffers[name]))
                buffers[name].extend(chunk.raw[:min(room, size.value)])
                if size.value > room:
                    overflow.set()

        for name in buffers:
            read_handle, write_handle = HANDLE(), HANDLE()
            check(kernel32.CreatePipe(ctypes.byref(read_handle), ctypes.byref(write_handle),
                                      ctypes.byref(security), 0), "CreatePipe")
            handles.extend((read_handle, write_handle))
            check(kernel32.SetHandleInformation(read_handle, 1, 0), "Protect pipe read handle")
            inherited.append(write_handle)
            reader = threading.Thread(target=drain, args=(name, read_handle), daemon=True)
            readers.append(reader)
            reader.start()
        required = SIZE_T()
        kernel32.InitializeProcThreadAttributeList(None, 4, 0, ctypes.byref(required))
        memory_attributes = ctypes.create_string_buffer(required.value)
        attr_list = ctypes.cast(memory_attributes, LPVOID)
        check(kernel32.InitializeProcThreadAttributeList(
            attr_list, 4, 0, ctypes.byref(required)), "Init process attributes")
        attr_initialized = True
        # Assign during CreateProcess, rather than leaving a suspended process
        # orphaned if the supervisor dies before a separate AssignProcess call.
        # Keep the array alive through DeleteProcThreadAttributeList.
        creation_jobs = (HANDLE * 1)(job)
        check(kernel32.UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
              ctypes.cast(creation_jobs, LPVOID), ctypes.sizeof(creation_jobs), None, None),
              "Set creation-time Job Object")
        inherited_array = (HANDLE * len(inherited))(*inherited)
        check(kernel32.UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
              ctypes.cast(inherited_array, LPVOID), ctypes.sizeof(inherited_array), None, None),
              "Set inherited handles")
        # Winsock needs registry catalog access and socket device access.
        # The four package-scoped WFP blocks are already committed; they,
        # rather than omission of capabilities, enforce the network policy.
        capability_names = ["registryRead", "internetClient"]
        for capability_name in capability_names:
            runtime_capabilities.append(_capability_sid(capability_name))
        result["runtime"]["runtime_capabilities"] = capability_names
        capability_array = (SID_AND_ATTRIBUTES * len(runtime_capabilities))(
            *(SID_AND_ATTRIBUTES(value, 4) for value in runtime_capabilities))
        capabilities = SECURITY_CAPABILITIES(sid, ctypes.cast(capability_array, LPVOID),
                                             len(runtime_capabilities), 0)
        check(kernel32.UpdateProcThreadAttribute(
            attr_list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(capabilities), ctypes.sizeof(capabilities), None, None),
            "Set AppContainer SID")
        # LPAC opts out of ambient ALL APPLICATION PACKAGES grants, otherwise
        # unrelated application data readable by that group escapes fs scope.
        opt_out = DWORD(1)
        check(kernel32.UpdateProcThreadAttribute(attr_list, 0, 0x0002000F,
              ctypes.byref(opt_out), ctypes.sizeof(opt_out), None, None), "Set LPAC policy")
        result["runtime"]["low_privilege_appcontainer"] = True
        startup = STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        info_ = startup.StartupInfo
        info_.hStdInput, info_.hStdOutput, info_.hStdError = inherited
        startup.lpAttributeList = attr_list
        values = {**env, "SystemRoot": os.environ["SystemRoot"],
                  "WINDIR": os.environ["SystemRoot"], "LOCALAPPDATA": str(local_data),
                  "TEMP": str(app_temp), "TMP": str(app_temp)}
        block = "\0".join(f"{k}={v}" for k, v in sorted(values.items()))
        env_buffer = ctypes.create_unicode_buffer(block + "\0\0")
        cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
        parent_token, restricted = HANDLE(), HANDLE()
        check(advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0xF01FF, ctypes.byref(parent_token)),
            "Open parent token")
        handles.append(parent_token)
        check(advapi32.CreateRestrictedToken(parent_token, 1, 0, None, 0, None, 0, None,
                                             ctypes.byref(restricted)), "CreateRestrictedToken")
        handles.append(restricted)
        info = PROCESS_INFORMATION()
        flags = (EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED
                 | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW)
        check(advapi32.CreateProcessAsUserW(restricted, command[0], cmdline, None, None, True,
              flags, ctypes.cast(env_buffer, LPVOID), str(cwd), ctypes.byref(startup),
              ctypes.byref(info)),
              "CreateProcessAsUserW(AppContainer)")
        process, thread = info.hProcess, info.hThread
        safe_to_release_network = False
        assigned = True  # Successful creation applied PROC_THREAD_ATTRIBUTE_JOB_LIST.
        result["runtime"]["job_assigned_at_creation"] = True
        result["runtime"]["pid"] = info.dwProcessId
        handles.extend((process, thread))
        if not token_matches(process, sid_text):
            raise OSError("Child token does not match the requested AppContainer")
        if before_resume is not None:
            before_resume()
        # Close host copies of the pipe writers: EOF now means the job closed them.
        for handle in inherited[1:]:
            kernel32.CloseHandle(handle)
            handles.remove(handle)
        deadline = time.monotonic() + timeout
        if kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            raise fail("ResumeThread")
        while active_job_processes(job):
            if time.monotonic() >= deadline or overflow.is_set() or reader_errors:
                result["timed_out"] = time.monotonic() >= deadline
                check(kernel32.TerminateJobObject(job, 124), "TerminateJobObject")
                break
            time.sleep(0.01)
        if not wait_job_empty(job, time.monotonic() + 5):
            cleanup_errors.append("Job still has active processes after termination")
        code = DWORD()
        check(kernel32.GetExitCodeProcess(process, ctypes.byref(code)), "GetExitCodeProcess")
        result["exit_code"] = code.value
    except Exception as exc:
        result["failure"] = f"{type(exc).__name__}: {exc}"
    finally:
        if process and not assigned:
            stopped = kernel32.TerminateProcess(process, 1)
            waited = kernel32.WaitForSingleObject(process, 5000)
            safe_to_release_network = waited == WAIT_OBJECT_0
            if not stopped or not safe_to_release_network:
                cleanup_errors.append("Unassigned process termination was not confirmed")
        if job and assigned:
            try:
                if active_job_processes(job):
                    check(kernel32.TerminateJobObject(job, 1), "TerminateJobObject(cleanup)")
                    if not wait_job_empty(job, time.monotonic() + 5):
                        cleanup_errors.append("Job did not become empty")
                safe_to_release_network = active_job_processes(job) == 0
            except OSError as exc:
                cleanup_errors.append(str(exc))
        # Writer handles must close before waiting for readers on setup failure.
        for handle in locals().get("inherited", [])[1:]:
            if handle in handles:
                kernel32.CloseHandle(handle)
                handles.remove(handle)
        for reader in readers:
            reader.join(2)
            if reader.is_alive():
                cleanup_errors.append("Output pipe did not drain")
        if attr_initialized:
            kernel32.DeleteProcThreadAttributeList(attr_list)
        for capability in runtime_capabilities:
            kernel32.LocalFree(capability)
        for handle in reversed(handles):
            kernel32.CloseHandle(handle)
        if network is not None:
            # Keep persistent denies if process termination could not be
            # established. Removing isolation is never a cleanup shortcut.
            if not safe_to_release_network:
                cleanup_errors.append("WFP deny rules retained for degraded job")
            else:
                cleanup_errors.extend(network.close())
        if sid:
            for path in reversed(granted):
                if not os.path.lexists(path):
                    continue
                try:
                    reparse = path.lstat().st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT
                    if path.is_dir() and not reparse:
                        cleanup_errors.extend(remove_sid_tree(path, sid_text))
                    else:
                        grant(path, sid_text, None)
                except Exception as exc:
                    cleanup_errors.append(f"ACL cleanup {path}: {exc}")
            error = remove_profile(profile, sid)
            if error:
                cleanup_errors.append(error)
        for pinned in reversed(pinned_acls):
            try:
                pinned.restore()
            except Exception as exc:
                cleanup_errors.append(f"Restore DACL {pinned.path}: {exc}")
            finally:
                pinned.close()
        kernel32.ReleaseMutex(mutex)
        kernel32.CloseHandle(mutex)
    result["stdout"] = buffers["stdout"].decode("utf-8", "replace")
    result["stderr"] = buffers["stderr"].decode("utf-8", "replace")
    if result.get("failure"):
        result["stderr"] += "\n" + result["failure"]
    result["truncated"] = overflow.is_set()
    result["cleanup_errors"].extend(reader_errors)
    return result
