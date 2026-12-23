#include "pcap_local.h"

#include <stdlib.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#else
#include <sys/stat.h>
#endif

static void check(int condition, const char *explanation)
{
    if (!condition) {
        fprintf(stderr, "PCAP staging: %s\n", explanation);
        exit(1);
    }
}

static void check_byte(const char *name, int expected)
{
    FILE *file = fopen(name, "rb");
    check(file != NULL, "final name must be readable");
    check(fgetc(file) == expected && fgetc(file) == EOF && !ferror(file),
        "final bytes must be unchanged");
    check(fclose(file) == 0, "cannot close fixture");
}

#if defined(_WIN32)
static const char shared_parent[] = "wiretap-local-pcap-permission-fixture";

static TOKEN_USER *current_user(void)
{
    HANDLE token = NULL;
    DWORD needed = 0;
    TOKEN_USER *user;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE,
        "cannot query the Windows test account");
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    check(needed > 0, "cannot size the Windows test account fixture");
    user = malloc(needed);
    check(user != NULL, "cannot allocate the Windows test account fixture");
    check(GetTokenInformation(token, TokenUser, user, needed, &needed) != FALSE,
        "cannot load the Windows test account fixture");
    (void)CloseHandle(token);
    return user;
}

static void create_inheritable_parent(PSID sid)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    char sddl[512];
    char *sid_text = NULL;
    int n;
    SECURITY_ATTRIBUTES attributes = {0};

    check(ConvertSidToStringSidA(sid, &sid_text) != FALSE, "cannot encode the test SID");
    /* The test folder alone grants Everyone inheritable read access. Exports
       under it must be actively protected, not just match a default ACL. */
    n = snprintf(sddl, sizeof sddl, "D:P(A;OICI;FA;;;%s)(A;OICI;FR;;;WD)", sid_text);
    (void)LocalFree(sid_text);
    check(n > 0 && (size_t)n < sizeof sddl, "cannot format the test directory ACL");
    check(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &descriptor,
        NULL) != FALSE, "cannot build the test directory ACL");
    attributes.nLength = (DWORD)sizeof attributes;
    attributes.lpSecurityDescriptor = descriptor;
    check(CreateDirectoryA(shared_parent, &attributes) != FALSE, "cannot create the test fixture directory");
    (void)LocalFree(descriptor);
}

static void check_private_acl(HANDLE file, PSID user)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    ACL *dacl = NULL;
    PSID owner = NULL;
    DWORD revision = 0;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    void *raw_ace = NULL;
    ACCESS_ALLOWED_ACE *ace;
    check(GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, NULL, &dacl, NULL, &descriptor) == ERROR_SUCCESS, "cannot independently read the PCAP ACL");
    check(owner != NULL && EqualSid(owner, user), "PCAP must be owned by the current user");
    check(GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0, "PCAP ACL must not inherit the directory ACL");
    check(dacl != NULL && dacl->AceCount == 1 && GetAce(dacl, 0, &raw_ace),
        "PCAP must grant exactly one file ACE");
    ace = raw_ace;
    check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
        ace->Mask == FILE_ALL_ACCESS && EqualSid(&ace->SidStart, user),
        "PCAP must grant permissions to the current user only");
    (void)LocalFree(descriptor);
}
#endif

int main(void)
{
#if defined(_WIN32)
    const char name[] = "wiretap-local-pcap-permission-fixture\\wiretap-pcap-stage-concurrent.pcap";
    TOKEN_USER *user = current_user();
    HANDLE published;
#else
    const char name[] = "wiretap-pcap-stage-concurrent.pcap";
#endif
    PcapStage output;
    FILE *late;
    const char *error;
#if defined(_WIN32)
    create_inheritable_parent(user->User.Sid);
#endif
    error = pcap_stage_open(&output, name);
    check(error == NULL, error == NULL ? "" : error);
#if defined(_WIN32)
    check_private_acl((HANDLE)_get_osfhandle(_fileno(output.file)), user->User.Sid);
#endif
    check(fputc('P', output.file) == 'P', "cannot fill test stage");
    /* Simulate a second operation reserving the destination after we staged. */
    late = fopen(name, "wbx");
    check(late != NULL, "cannot exclusively reserve the concurrent destination");
    check(fputc('L', late) == 'L' && fclose(late) == 0, "cannot write competing fixture");
    check(pcap_stage_commit(&output) != NULL, "race must refuse to replace the late destination");
    check(output.file == NULL && output.state == NULL, "failed publication must close the stage");
    check_byte(name, 'L');
    check(remove(name) == 0, "cannot remove competing fixture");

    error = pcap_stage_open(&output, name);
    check(error == NULL, error == NULL ? "" : error);
    check(fputc('P', output.file) == 'P', "cannot fill replacement-free stage");
    error = pcap_stage_commit(&output);
    check(error == NULL, error == NULL ? "" : error);
    check_byte(name, 'P');
#if defined(_WIN32)
    published = CreateFileA(name, READ_CONTROL, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    check(published != INVALID_HANDLE_VALUE, "cannot independently reopen the published fixture");
    check_private_acl(published, user->User.Sid);
    (void)CloseHandle(published);
    free(user);
#else
    {
        struct stat info;
        check(stat(name, &info) == 0 && (info.st_mode & (S_IRWXG | S_IRWXO)) == 0,
            "export must not be readable by another account by default");
    }
#endif
    check(remove(name) == 0, "cannot remove completed fixture");
#if defined(_WIN32)
    check(RemoveDirectoryA(shared_parent) != FALSE, "cannot remove the disposable ACL fixture directory");
#endif
    return 0;
}
