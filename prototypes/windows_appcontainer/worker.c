#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <aclapi.h>
#include <stdio.h>
#include <wchar.h>

#define TOKEN_IS_APP_CONTAINER 29
#define TOKEN_APP_CONTAINER_SID 31
#define TOKEN_USER_CLASS 1
#define PROTECTED_DACL_DENIED_OUTPUT_WRITTEN 100001

typedef int (__cdecl *probe_fn)(void);
static const char marker[] = "native DLL loaded; protected output write succeeded\n";

static int network_probe(unsigned short port, int *error_out) {
    WSADATA data;
    int startup = WSAStartup(MAKEWORD(2, 2), &data);
    if (startup != 0) { *error_out = startup; return 0; }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { WSACleanup(); return 0; }
    struct sockaddr_in target;
    ZeroMemory(&target, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    target.sin_addr.s_addr = inet_addr("127.0.0.1");
    int rc = connect(s, (struct sockaddr *)&target, sizeof(target));
    int error = rc == 0 ? 0 : WSAGetLastError();
    *error_out = error;
    closesocket(s);
    WSACleanup();
    return error == WSAEACCES || error == WSAENETUNREACH ||
           error == WSAEHOSTUNREACH || error == WSAETIMEDOUT;
}

/* Create a file with a protected DACL containing the AppContainer SID.
   This models a workload preserving its grant against parent inheritance cleanup. */
static int create_protected_output(const wchar_t *path) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        fwprintf(stderr, L"protected-stage=OpenProcessToken error=%lu\n", GetLastError());
        return (int)GetLastError();
    }
    DWORD app_bytes = 0, user_bytes = 0;
    GetTokenInformation(token, TOKEN_APP_CONTAINER_SID, NULL, 0, &app_bytes);
    GetTokenInformation(token, TOKEN_USER_CLASS, NULL, 0, &user_bytes);
    if (!app_bytes || !user_bytes) { CloseHandle(token); return (int)GetLastError(); }
    void *app_buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, app_bytes);
    void *user_buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, user_bytes);
    if (!app_buffer || !user_buffer) {
        if (app_buffer) HeapFree(GetProcessHeap(), 0, app_buffer);
        if (user_buffer) HeapFree(GetProcessHeap(), 0, user_buffer);
        CloseHandle(token);
        return ERROR_OUTOFMEMORY;
    }
    if (!GetTokenInformation(token, TOKEN_APP_CONTAINER_SID, app_buffer, app_bytes, &app_bytes) ||
        !GetTokenInformation(token, TOKEN_USER_CLASS, user_buffer, user_bytes, &user_bytes)) {
        DWORD error = GetLastError();
        fwprintf(stderr, L"protected-stage=GetTokenInformation error=%lu\n", error);
        HeapFree(GetProcessHeap(), 0, app_buffer);
        HeapFree(GetProcessHeap(), 0, user_buffer);
        CloseHandle(token);
        return (int)error;
    }
    PSID app_sid = ((TOKEN_APPCONTAINER_INFORMATION *)app_buffer)->TokenAppContainer;
    PSID user_sid = ((TOKEN_USER *)user_buffer)->User.Sid;
    BYTE acl_bytes[1024];
    PACL acl = (PACL)acl_bytes;
    SECURITY_DESCRIPTOR descriptor;
    if (!InitializeAcl(acl, sizeof(acl_bytes), ACL_REVISION) ||
        !AddAccessAllowedAceEx(acl, ACL_REVISION, 0, GENERIC_ALL, user_sid) ||
        !AddAccessAllowedAceEx(acl, ACL_REVISION, 0, GENERIC_ALL, app_sid) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&descriptor, user_sid, FALSE) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        DWORD error = GetLastError();
        fwprintf(stderr, L"protected-stage=SecurityDescriptor error=%lu\n", error);
        HeapFree(GetProcessHeap(), 0, app_buffer);
        HeapFree(GetProcessHeap(), 0, user_buffer);
        CloseHandle(token);
        return (int)error;
    }
    /* Preserve all principals needed by the host's restricted token. Merely
       replacing the DACL with user+package loses additional restricted SIDs
       on some Windows Server configurations, so it tests a different refusal.
       Protect a copy of the granted parent DACL instead: the package ACE is
       retained independently of subsequent parent inheritance cleanup. */
    wchar_t parent[4096];
    wcsncpy(parent, path, 4095); parent[4095] = 0;
    wchar_t *slash = wcsrchr(parent, L'\\');
    if (!slash) slash = wcsrchr(parent, L'/');
    if (!slash) { CloseHandle(token); return ERROR_INVALID_NAME; }
    *slash = 0;
    PACL inherited = NULL;
    PSECURITY_DESCRIPTOR parent_descriptor = NULL;
    DWORD acl_status = GetNamedSecurityInfoW(parent, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, NULL, NULL, &inherited, NULL, &parent_descriptor);
    if (acl_status || !SetSecurityDescriptorDacl(&descriptor, TRUE, inherited, FALSE)) {
        if (parent_descriptor) LocalFree(parent_descriptor);
        HeapFree(GetProcessHeap(), 0, app_buffer);
        HeapFree(GetProcessHeap(), 0, user_buffer);
        CloseHandle(token);
        return acl_status ? (int)acl_status : (int)GetLastError();
    }
    SECURITY_ATTRIBUTES security = {sizeof(security), &descriptor, FALSE};
    HANDLE output = CreateFileW(path, GENERIC_WRITE, 0, &security, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD creation_error = output == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    LocalFree(parent_descriptor);
    if (output == INVALID_HANDLE_VALUE) {
        DWORD error = creation_error;
        fwprintf(stderr, L"protected-stage=CreateFileW error=%lu\n", error);
        HANDLE plain = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        fwprintf(stderr, L"plain-output-handle=%d error=%lu\n", plain != INVALID_HANDLE_VALUE,
                 plain == INVALID_HANDLE_VALUE ? GetLastError() : 0);
        if (plain != INVALID_HANDLE_VALUE) {
            DWORD plain_written = 0;
            BOOL plain_ok = WriteFile(plain, marker, (DWORD)(sizeof(marker) - 1), &plain_written, NULL);
            CloseHandle(plain);
            if (plain_ok && plain_written == sizeof(marker) - 1 && error == ERROR_ACCESS_DENIED)
                error = PROTECTED_DACL_DENIED_OUTPUT_WRITTEN;
        }
        HeapFree(GetProcessHeap(), 0, app_buffer);
        HeapFree(GetProcessHeap(), 0, user_buffer);
        CloseHandle(token);
        return (int)error;
    }
    DWORD written = 0;
    BOOL wrote = WriteFile(output, marker, (DWORD)(sizeof(marker) - 1), &written, NULL);
    CloseHandle(output);
    HeapFree(GetProcessHeap(), 0, app_buffer);
    HeapFree(GetProcessHeap(), 0, user_buffer);
    CloseHandle(token);
    return wrote && written == sizeof(marker) - 1 ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 9 || wcscmp(argv[1], L"--dll") ||
        wcscmp(argv[3], L"--output") || wcscmp(argv[5], L"--denied") ||
        wcscmp(argv[7], L"--port")) {
        fwprintf(stderr, L"usage: worker.exe --dll DLL --output FILE --denied FILE --port PORT\n");
        return 10;
    }
    HMODULE library = LoadLibraryW(argv[2]);
    if (!library) {
        fwprintf(stderr, L"LoadLibraryW failed: %lu\n", GetLastError());
        return 11;
    }
    probe_fn probe = (probe_fn)GetProcAddress(library, "nazelo_native_probe");
    if (!probe || probe() != 73) {
        fwprintf(stderr, L"native DLL probe failed\n");
        FreeLibrary(library);
        return 12;
    }
    int protected_status = create_protected_output(argv[4]);
    if (protected_status != ERROR_SUCCESS && protected_status != PROTECTED_DACL_DENIED_OUTPUT_WRITTEN) {
        fwprintf(stderr, L"protected DACL output creation failed: %d\n", protected_status);
        FreeLibrary(library);
        return 15;
    }
    HANDLE denied = CreateFileW(argv[6], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL outside_write_denied = denied == INVALID_HANDLE_VALUE &&
                                GetLastError() == ERROR_ACCESS_DENIED;
    if (denied != INVALID_HANDLE_VALUE) {
        CloseHandle(denied);
        DeleteFileW(argv[6]);
    }
    int network_error = 0;
    int network_blocked = network_probe((unsigned short)wcstoul(argv[8], NULL, 10),
                                        &network_error);
    wprintf(L"dll_loaded=1 output_write=1 outside_write_denied=%d protected_dacl=%d protected_dacl_denied=%d network_blocked=%d network_error=%d\n",
            outside_write_denied, protected_status == ERROR_SUCCESS,
            protected_status == PROTECTED_DACL_DENIED_OUTPUT_WRITTEN, network_blocked, network_error);
    FreeLibrary(library);
    return outside_write_denied && network_blocked ? 0 : 14;
}
