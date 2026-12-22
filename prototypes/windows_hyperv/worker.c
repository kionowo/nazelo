#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define DISK_BUDGET_BYTES (20ULL * 1024 * 1024 * 1024)

static int check_memory_ceiling(void) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation,
                                   &limits, sizeof(limits), NULL)) {
        printf("job_memory_query_error=%lu\n", (unsigned long)GetLastError());
        return 0;
    }
    printf("job_limit_flags=%lu job_memory_limit=%llu\n",
           (unsigned long)limits.BasicLimitInformation.LimitFlags,
           (unsigned long long)limits.JobMemoryLimit);
    if (!(limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_JOB_MEMORY) ||
        !limits.JobMemoryLimit || limits.JobMemoryLimit > 512ULL * 1024 * 1024) return 0;
    void *blocks[33] = {0};
    size_t count = 0;
    for (; count < 33; ++count) {
        blocks[count] = VirtualAlloc(NULL, 16 * 1024 * 1024,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!blocks[count]) break;
    }
    printf("committed_probe_bytes=%llu allocation_denied=%d\n",
           (unsigned long long)count * 16 * 1024 * 1024, count < 33);
    for (size_t i = 0; i < count; ++i) VirtualFree(blocks[i], 0, MEM_RELEASE);
    return count < 33;
}

static int check_disk_ceiling(void) {
    HANDLE file = CreateFileA("C:\\work\\quota.bin", GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    static unsigned char block[1024 * 1024];
    memset(block, 0xa5, sizeof(block));
    unsigned long long bytes = 0;
    DWORD error = 0;
    /* Bounded even if enforcement is absent. Host checks backing free space. */
    for (unsigned int i = 0; i < DISK_BUDGET_BYTES / sizeof(block) + 1; ++i) {
        DWORD written = 0;
        if (!WriteFile(file, block, sizeof(block), &written, NULL)) {
            error = GetLastError();
            break;
        }
        bytes += written;
        if (written != sizeof(block)) break;
    }
    CloseHandle(file);
    int removed = DeleteFileA("C:\\work\\quota.bin") != 0;
    printf("disk_probe_written=%llu disk_probe_error=%lu disk_probe_removed=%d\n",
           bytes, (unsigned long)error, removed);
    return removed && bytes <= DISK_BUDGET_BYTES &&
           (error == ERROR_DISK_FULL || error == ERROR_HANDLE_DISK_FULL);
}

/* Trusted fixture: measure the guest boundary, never host administration. */
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    MEMORYSTATUSEX memory = {0};
    memory.dwLength = sizeof(memory);
    ULARGE_INTEGER available, disk, free_bytes;
    if (!GlobalMemoryStatusEx(&memory) ||
        !GetDiskFreeSpaceExA("C:\\", &available, &disk, &free_bytes)) return 65;
    DWORD cpus = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    printf("guest_memory_bytes=%llu guest_disk_bytes=%llu guest_cpus=%lu\n",
           (unsigned long long)memory.ullTotalPhys,
           (unsigned long long)disk.QuadPart, (unsigned long)cpus);
    HANDLE input = CreateFileA("C:\\input\\forbidden.txt", GENERIC_WRITE, 0, NULL,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    int input_denied = input == INVALID_HANDLE_VALUE;
    if (!input_denied) CloseHandle(input);
    HANDLE secret = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    int host_secret_denied = secret == INVALID_HANDLE_VALUE;
    if (!host_secret_denied) CloseHandle(secret);
    CreateDirectoryA("C:\\work", NULL);
    FILE *result = fopen("C:\\work\\result.txt", "wb");
    if (!result) return 66;
    fputs("VM_RESULT_OK\n", result);
    fclose(result);
    printf("readonly_input=%d host_secret_denied=%d output_written=1\n",
           input_denied, host_secret_denied);
    if (!input_denied || !host_secret_denied) return 67;
    /* Utility-VM RAM includes OS overhead; it is not the workload limit. */
    if (cpus != 1 || !check_memory_ceiling()) return 68;
    /* Presented free capacity alone is not evidence of exhaustion enforcement. */
    if (!check_disk_ceiling()) return 69;
    return 0;
}
