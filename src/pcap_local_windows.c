#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pcap_local.h"
#include "pcap_path.h"

typedef struct {
    SECURITY_ATTRIBUTES attributes;
    SECURITY_DESCRIPTOR descriptor;
    TOKEN_USER *user;
    ACL *acl;
} PrivateSecurity;

typedef struct {
    char full[MAX_PATH];
    HANDLE parents[PCAP_PATH_COMPONENTS];
    size_t count;
    HANDLE handle;
    PrivateSecurity security;
} WindowsPath;

static void close_parents(WindowsPath *path)
{
    while (path->count != 0) {
        (void)CloseHandle(path->parents[--path->count]);
    }
}

static bool attributes(HANDLE handle, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

static bool pin_directory(WindowsPath *path, const char *name)
{
    /* Use the literal component, never a reparse target. With no delete sharing,
       already verified directories cannot be renamed until the operation ends. */
    HANDLE handle = CreateFileA(name, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (!attributes(handle, true) || path->count == PCAP_PATH_COMPONENTS) {
        (void)CloseHandle(handle);
        return false;
    }
    path->parents[path->count++] = handle;
    return true;
}

static bool resolve_path(WindowsPath *path, const char *name, bool output)
{
    PcapPath parts;
    char root[4] = "C:\\";
    DWORD kind, length;

    if (!pcap_path_parse(&parts, name, true) || (output && !pcap_path_export_name(&parts))) {
        return false;
    }
    length = GetFullPathNameA(name, MAX_PATH, path->full, NULL);
    if (length == 0 || length >= MAX_PATH || !pcap_path_parse(&parts, path->full, true) ||
        !parts.absolute || parts.drive == '\0') {
        return false;
    }
    root[0] = parts.drive;
    kind = GetDriveTypeA(root);
    if ((kind != DRIVE_FIXED && kind != DRIVE_REMOVABLE && kind != DRIVE_RAMDISK) ||
        !pin_directory(path, root)) {
        return false;
    }
    for (char *p = path->full; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\\';
        }
    }
    for (char *p = path->full + 3; *p != '\0'; ++p) {
        if (*p == '\\') {
            bool pinned;
            *p = '\0';
            pinned = pin_directory(path, path->full);
            *p = '\\';
            if (!pinned) {
                return false;
            }
        }
    }
    return true;
}

static FILE *try_stream(HANDLE handle, bool writing)
{
    int mode = (writing ? _O_WRONLY : _O_RDONLY) | _O_BINARY | _O_NOINHERIT;
    int fd = _open_osfhandle((intptr_t)handle, mode);
    FILE *file;
    if (fd < 0) {
        (void)CloseHandle(handle);
        return NULL;
    }
    file = _fdopen(fd, writing ? "wb" : "rb");
    if (file == NULL) {
        (void)_close(fd);
    }
    return file;
}

const char *pcap_local_read(const char *name, FILE **file)
{
    WindowsPath path = {0};
    HANDLE handle;
    *file = NULL;
    if (!resolve_path(&path, name, false)) {
        close_parents(&path);
        return "Choose a regular local saved PCAP path without links or Windows device names.";
    }
    handle = CreateFileA(path.full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    close_parents(&path);
    if (handle == INVALID_HANDLE_VALUE) {
        return "Cannot open the selected regular saved PCAP file.";
    }
    if (!attributes(handle, false)) {
        (void)CloseHandle(handle);
        return "Choose an existing regular saved PCAP file (not a link).";
    }
    *file = try_stream(handle, false);
    return *file != NULL ? NULL : "Cannot read the selected saved PCAP file.";
}

bool pcap_source_info(FILE *file, PcapSourceInfo *info)
{
    intptr_t native = _get_osfhandle(_fileno(file));
    BY_HANDLE_FILE_INFORMATION source;
    if (native == -1 || !GetFileInformationByHandle((HANDLE)native, &source)) {
        return false;
    }
    *info = (PcapSourceInfo){0};
    info->length = ((uint64_t)source.nFileSizeHigh << 32) | source.nFileSizeLow;
    info->stamps[0] = source.ftLastWriteTime.dwHighDateTime;
    info->stamps[1] = source.ftLastWriteTime.dwLowDateTime;
    return true;
}

static bool init_private_security(PrivateSecurity *security, HANDLE parent)
{
    HANDLE token = NULL;
    DWORD flags = 0, bytes = 0;
    DWORD acl_bytes;
    PSID sid;
    BOOL received;
    if (!GetVolumeInformationByHandleW(parent, NULL, 0, NULL, NULL, &flags, NULL, 0) ||
        (flags & FILE_PERSISTENT_ACLS) == 0 ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &bytes);
    if (bytes == 0) {
        (void)CloseHandle(token);
        return false;
    }
    security->user = malloc(bytes);
    if (security->user == NULL) {
        (void)CloseHandle(token);
        return false;
    }
    received = GetTokenInformation(token, TokenUser, security->user, bytes, &bytes);
    (void)CloseHandle(token);
    if (!received || !IsValidSid(security->user->User.Sid)) {
        return false;
    }
    sid = security->user->User.Sid;
    acl_bytes = (DWORD)(sizeof(ACL) + offsetof(ACCESS_ALLOWED_ACE, SidStart)) + GetLengthSid(sid);
    security->acl = malloc(acl_bytes);
    if (security->acl == NULL ||
        !InitializeAcl(security->acl, acl_bytes, ACL_REVISION) ||
        !AddAccessAllowedAce(security->acl, ACL_REVISION, FILE_ALL_ACCESS, sid) ||
        !InitializeSecurityDescriptor(&security->descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&security->descriptor, sid, FALSE) ||
        !SetSecurityDescriptorDacl(&security->descriptor, TRUE, security->acl, FALSE) ||
        !SetSecurityDescriptorControl(&security->descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        return false;
    }
    security->attributes.nLength = (DWORD)sizeof security->attributes;
    security->attributes.lpSecurityDescriptor = &security->descriptor;
    security->attributes.bInheritHandle = FALSE;
    return true;
}

static bool verify_private_security(const WindowsPath *stage)
{
    ACL *dacl = NULL;
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    ACL_SIZE_INFORMATION size = {0};
    void *raw_ace = NULL;
    bool verified = false;
    DWORD status = GetSecurityInfo(stage->handle, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &dacl, NULL, &descriptor);
    PSID user = stage->security.user->User.Sid;

    if (status == ERROR_SUCCESS && owner != NULL && dacl != NULL &&
        EqualSid(owner, user) && GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &size, (DWORD)sizeof size, AclSizeInformation) && size.AceCount == 1 &&
        GetAce(dacl, 0, &raw_ace)) {
        ACCESS_ALLOWED_ACE *ace = raw_ace;
        verified = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
            ace->Mask == FILE_ALL_ACCESS &&
            ace->Header.AceSize >= (DWORD)offsetof(ACCESS_ALLOWED_ACE, SidStart) + GetLengthSid(user) &&
            EqualSid((PSID)&ace->SidStart, user);
    }
    if (descriptor != NULL) {
        (void)LocalFree(descriptor);
    }
    return verified;
}

static void discard(HANDLE handle)
{
    FILE_DISPOSITION_INFO disposition = {TRUE};
    (void)SetFileInformationByHandle(handle, FileDispositionInfo, &disposition,
        (DWORD)sizeof disposition);
}

void pcap_stage_abort(PcapStage *output)
{
    WindowsPath *stage = output->state;
    if (stage != NULL) {
        if (output->file != NULL) {
            discard(stage->handle);
            (void)fclose(output->file);
        }
        close_parents(stage);
        free(stage->security.acl);
        free(stage->security.user);
        free(stage);
    }
    *output = (PcapStage){0};
}

static const char *stage_error(PcapStage *output, const char *error)
{
    pcap_stage_abort(output);
    return error;
}

const char *pcap_stage_open(PcapStage *output, const char *name)
{
    WindowsPath *stage = calloc(1, sizeof *stage);
    char candidate[MAX_PATH];
    size_t parent_chars;
    *output = (PcapStage){0};
    if (stage == NULL) {
        return "Not enough memory to stage the PCAP.";
    }
    output->state = stage;
    if (!resolve_path(stage, name, true)) {
        return stage_error(output, "Choose a new local .pcap path without links or Windows device names.");
    }
    if (GetFileAttributesA(stage->full) != INVALID_FILE_ATTRIBUTES) {
        return stage_error(output, "PCAP destination already exists; nothing was overwritten.");
    }
    if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        return stage_error(output, "Cannot check the PCAP destination.");
    }
    if (!init_private_security(&stage->security, stage->parents[stage->count - 1])) {
        return stage_error(output, "Cannot establish private PCAP permissions. Choose a local ACL-capable volume.");
    }
    parent_chars = (size_t)(strrchr(stage->full, '\\') - stage->full) + 1u;
    for (unsigned i = 0; i < 32; ++i) {
        int n = snprintf(candidate, sizeof candidate, "%.*s.wiretap-%lu-%u.capture",
            (int)parent_chars, stage->full, (unsigned long)GetCurrentProcessId(), i);
        if (n < 0 || (size_t)n >= sizeof candidate) {
            break;
        }
        stage->handle = CreateFileA(candidate, GENERIC_WRITE | DELETE | READ_CONTROL, 0,
            &stage->security.attributes, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (stage->handle != INVALID_HANDLE_VALUE) {
            int fd;
            if (!verify_private_security(stage)) {
                discard(stage->handle);
                (void)CloseHandle(stage->handle);
                return stage_error(output, "Cannot verify private PCAP staging permissions; nothing was exported.");
            }
            fd = _open_osfhandle((intptr_t)stage->handle, _O_WRONLY | _O_BINARY | _O_NOINHERIT);
            if (fd < 0) {
                discard(stage->handle);
                (void)CloseHandle(stage->handle);
                break;
            }
            output->file = _fdopen(fd, "wb");
            if (output->file == NULL) {
                discard(stage->handle);
                (void)_close(fd);
                break;
            }
            return NULL;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            break;
        }
    }
    return stage_error(output, "Cannot create private staging beside the PCAP destination.");
}

const char *pcap_stage_commit(PcapStage *output)
{
    WindowsPath *stage = output->state;
    FILE_RENAME_INFO *info;
    BOOL renamed;
    DWORD error;
    int chars;
    DWORD size = (DWORD)(sizeof *info + MAX_PATH * sizeof(WCHAR));
    if (fflush(output->file) != 0 || !FlushFileBuffers(stage->handle)) {
        return stage_error(output, "Cannot flush the staged PCAP; nothing was exported.");
    }
    if (!verify_private_security(stage)) {
        return stage_error(output, "PCAP permissions could not be verified; nothing was exported.");
    }
    info = calloc(1, (size_t)size);
    if (info == NULL) {
        return stage_error(output, "Not enough memory to finish the PCAP; nothing was exported.");
    }
    chars = MultiByteToWideChar(CP_ACP, 0, stage->full, -1, info->FileName, MAX_PATH);
    if (chars <= 0) {
        free(info);
        return stage_error(output, "Cannot encode the PCAP destination.");
    }
    info->ReplaceIfExists = FALSE;
    info->RootDirectory = NULL;
    info->FileNameLength = (DWORD)(chars - 1) * (DWORD)sizeof(WCHAR);
    renamed = SetFileInformationByHandle(stage->handle, FileRenameInfo, info, size);
    error = renamed ? ERROR_SUCCESS : GetLastError();
    free(info);
    if (!renamed) {
        return stage_error(output, error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS ?
            "PCAP destination already exists; nothing was overwritten." :
            "Cannot publish the staged PCAP without overwriting; nothing was exported.");
    }
    /* Same-directory rename preserves this protected DACL. Verify on the same
       still-exclusive handle before releasing the saved file to readers. */
    if (!verify_private_security(stage)) {
        return stage_error(output, "PCAP permissions changed during publication; the copy was discarded.");
    }
    /* Publication is complete and flushed; never mark the renamed file for deletion. */
    (void)fclose(output->file);
    output->file = NULL;
    pcap_stage_abort(output);
    return NULL;
}
