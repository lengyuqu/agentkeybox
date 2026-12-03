#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <wincred.h>
#include <wtsapi32.h>

#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

enum {
    SCREEN_LOCKED = 4,
    SCREEN_UNKNOWN = 5,
    UNSAFE_DIRECTORY = 7,
    NOT_FOUND = 44,
    BAD_ARGUMENT = 64,
    STORE_ERROR = 70,
    KEY_LENGTH = 88,
    LEASE_PREFIX_LENGTH = 5,
    MAX_LEASE_MINUTES = 1440,
    MINUTE_MS = 60000
};

static TOKEN_USER *read_token_user(void)
{
    HANDLE token;
    DWORD size = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return NULL;
    }

    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *user = size ? LocalAlloc(LPTR, size) : NULL;
    if (user && !GetTokenInformation(token, TokenUser, user, size, &size)) {
        LocalFree(user);
        user = NULL;
    }
    CloseHandle(token);
    return user;
}

static int session_owner(const WTSINFOEX_LEVEL1_W *info, PSID process_sid)
{
    if (!info->UserName[0]) {
        return SCREEN_LOCKED;
    }
    WCHAR account[512], domain[512];
    if (swprintf(account, ARRAYSIZE(account), L"%ls%ls%ls", info->DomainName,
                 info->DomainName[0] ? L"\\" : L"", info->UserName) < 0) {
        return SCREEN_UNKNOWN;
    }
    BYTE session_sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_size = sizeof(session_sid), domain_size = ARRAYSIZE(domain);
    SID_NAME_USE use;
    if (!LookupAccountNameW(NULL, account, session_sid, &sid_size, domain, &domain_size, &use)) {
        return SCREEN_UNKNOWN;
    }
    return EqualSid(process_sid, session_sid) ? 0 : SCREEN_LOCKED;
}

static BOOL object_named(HANDLE object, const WCHAR *expected)
{
    WCHAR name[256];
    return object && GetUserObjectInformationW(object, UOI_NAME, name, sizeof(name), NULL) &&
           _wcsicmp(name, expected) == 0;
}

typedef struct {
    DWORD session_id;
    LUID logon_id;
    LONGLONG logon_time;
} CONSOLE_BINDING;

static BOOL same_binding(const CONSOLE_BINDING *left, const CONSOLE_BINDING *right)
{
    return left->session_id == right->session_id && left->logon_time == right->logon_time &&
           left->logon_id.LowPart == right->logon_id.LowPart &&
           left->logon_id.HighPart == right->logon_id.HighPart;
}

/* Unlike the legacy probe, 4 here means a real lock for this console owner. A disconnected
 * RDP session, fast user switch, noninteractive station or ambiguous transition is not a lock. */
static int lease_console(PSID sid, CONSOLE_BINDING *binding)
{
    DWORD session_id, size;
    LPWSTR buffer;
    HANDLE token;
    TOKEN_STATISTICS stats;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session_id) || session_id == 0 ||
        session_id != WTSGetActiveConsoleSessionId() ||
        !object_named(GetProcessWindowStation(), L"WinSta0") ||
        !object_named(GetThreadDesktop(GetCurrentThreadId()), L"Default") ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return SCREEN_UNKNOWN;
    }
    BOOL have_stats = GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &size);
    CloseHandle(token);
    if (!have_stats || !WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id,
                                                     WTSClientProtocolType, &buffer, &size)) {
        return SCREEN_UNKNOWN;
    }
    USHORT protocol = 1;
    if (size == sizeof(protocol)) {
        memcpy(&protocol, buffer, sizeof(protocol));
    }
    WTSFreeMemory(buffer);
    if (protocol != 0 || !WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id,
                                                     WTSSessionInfoEx, &buffer, &size)) {
        return SCREEN_UNKNOWN;
    }

    int state = SCREEN_UNKNOWN;
    const WTSINFOEXW *session = (const WTSINFOEXW *)buffer;
    if (size >= sizeof(*session) && session->Level == 1) {
        const WTSINFOEX_LEVEL1_W *info = &session->Data.WTSInfoExLevel1;
        if (info->SessionId == session_id && info->SessionState == WTSActive &&
            info->LogonTime.QuadPart > 0 && session_owner(info, sid) == 0) {
            if (info->SessionFlags == WTS_SESSIONSTATE_LOCK) {
                state = SCREEN_LOCKED;
            } else if (info->SessionFlags == WTS_SESSIONSTATE_UNLOCK) {
                HDESK desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
                if (desktop) {
                    if (object_named(desktop, L"Default")) {
                        state = 0;
                    }
                    CloseDesktop(desktop);
                }
            }
            binding->session_id = session_id;
            binding->logon_id = stats.AuthenticationId;
            binding->logon_time = info->LogonTime.QuadPart;
        }
    }
    WTSFreeMemory(buffer);
    return session_id == WTSGetActiveConsoleSessionId() ? state : SCREEN_UNKNOWN;
}

static int screen_state(PSID process_sid)
{
    DWORD session_id, size;
    LPWSTR buffer;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session_id)) {
        return SCREEN_UNKNOWN;
    }
    if (session_id == 0) {
        return SCREEN_LOCKED; /* Services have no user desktop. */
    }
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id,
                                     WTSSessionInfoEx, &buffer, &size)) {
        return SCREEN_UNKNOWN;
    }

    int state = SCREEN_UNKNOWN;
    const WTSINFOEXW *session = (const WTSINFOEXW *)buffer;
    if (size >= sizeof(*session) && session->Level == 1) {
        const WTSINFOEX_LEVEL1_W *info = &session->Data.WTSInfoExLevel1;
        if (info->SessionId == session_id) {
            if (info->SessionState != WTSActive || info->SessionFlags == WTS_SESSIONSTATE_LOCK) {
                state = SCREEN_LOCKED;
            } else if (info->SessionFlags == WTS_SESSIONSTATE_UNLOCK) {
                /* A Run As process can have a different SID in this same session. */
                state = session_owner(info, process_sid);
            }
        }
    }
    WTSFreeMemory(buffer);
    if (state != 0) {
        return state;
    }

    /* Refuse the lock screen and other secure desktops even during a WTS transition. */
    HDESK desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!desktop) {
        return SCREEN_UNKNOWN;
    }
    WCHAR name[256];
    BOOL known = GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name), NULL);
    CloseDesktop(desktop);
    if (!known) {
        return SCREEN_UNKNOWN;
    }
    return _wcsicmp(name, L"Default") == 0 ? 0 : SCREEN_LOCKED;
}

static BOOL private_path(WCHAR *path, PSID user_sid, BOOL directory, BOOL may_be_missing)
{
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        return may_be_missing && (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (!!(attributes & FILE_ATTRIBUTE_DIRECTORY) != directory)) {
        return FALSE;
    }

    /* Node's POSIX mode bits do not protect Windows logon tokens. Check the inherited DACL. */
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD result = GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, NULL, &dacl, NULL, &descriptor);
    BOOL safe = result == ERROR_SUCCESS && owner && dacl && EqualSid(owner, user_sid);
    for (DWORD i = 0; safe && i < dacl->AceCount; i++) {
        PVOID raw_ace;
        safe = GetAce(dacl, i, &raw_ace);
        if (!safe) {
            break;
        }
        const ACE_HEADER *header = raw_ace;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const ACCESS_ALLOWED_ACE *ace = raw_ace;
            PSID sid = (PSID)&ace->SidStart;
            safe = EqualSid(sid, user_sid) || IsWellKnownSid(sid, WinLocalSystemSid) ||
                   IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
                   ((header->AceFlags & INHERIT_ONLY_ACE) && IsWellKnownSid(sid, WinCreatorOwnerSid));
        } else if (header->AceType != ACCESS_DENIED_ACE_TYPE) {
            safe = FALSE;
        }
    }
    LocalFree(descriptor);
    return safe;
}

static BOOL valid_key(const BYTE *key, DWORD size)
{
    if (size != KEY_LENGTH || key[86] != '=' || key[87] != '=') {
        return FALSE;
    }
    for (size_t i = 0; i < 86; i++) {
        BYTE ch = key[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '+' || ch == '/')) {
            return FALSE;
        }
    }
    return TRUE;
}

static int read_key(WCHAR *target, PSID sid)
{
    PCREDENTIALW credential;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &credential)) {
        return GetLastError() == ERROR_NOT_FOUND ? NOT_FOUND : STORE_ERROR;
    }
    int result = STORE_ERROR;
    if (valid_key(credential->CredentialBlob, credential->CredentialBlobSize)) {
        result = screen_state(sid);
        if (result == 0) {
            DWORD written = 0;
            if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), credential->CredentialBlob,
                           credential->CredentialBlobSize, &written, NULL) || written != KEY_LENGTH) {
                result = STORE_ERROR;
            }
        }
    }
    SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    CredFree(credential);
    return result;
}

static int save_key(WCHAR *target, PSID sid)
{
    BYTE key[KEY_LENGTH + 1];
    if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
        return STORE_ERROR;
    }
    DWORD size = (DWORD)fread(key, 1, sizeof(key), stdin);
    int result = BAD_ARGUMENT;
    if (!ferror(stdin) && valid_key(key, size)) {
        result = screen_state(sid);
        if (result == 0) {
            CREDENTIALW credential = {0};
            credential.Type = CRED_TYPE_GENERIC;
            credential.TargetName = target;
            credential.CredentialBlob = key;
            credential.CredentialBlobSize = size;
            credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
            result = CredWriteW(&credential, 0) ? 0 : STORE_ERROR;
        }
    }
    SecureZeroMemory(key, sizeof(key));
    return result;
}

typedef struct {
    DWORD version;
    DWORD session_id;
    LUID logon_id;
    LONGLONG logon_time;
    ULONGLONG start;
    ULONGLONG end;
    BYTE key[KEY_LENGTH];
} LOCKED_LEASE_V1;

static BOOL lease_valid(const LOCKED_LEASE_V1 *lease, const CONSOLE_BINDING *binding)
{
    const CONSOLE_BINDING saved = {lease->session_id, lease->logon_id, lease->logon_time};
    ULONGLONG now = GetTickCount64();
    return lease->version == 1 && same_binding(&saved, binding) &&
           now >= lease->start && now < lease->end &&
           lease->end - lease->start <= (ULONGLONG)MAX_LEASE_MINUTES * MINUTE_MS &&
           (lease->end - lease->start) % MINUTE_MS == 0 &&
           valid_key(lease->key, sizeof(lease->key));
}

static int recheck_lease_console(PSID sid, const CONSOLE_BINDING *binding, BOOL unlocked_only)
{
    CONSOLE_BINDING current;
    int state = lease_console(sid, &current);
    if (state != 0 && state != SCREEN_LOCKED) {
        return state;
    }
    if (!same_binding(binding, &current)) {
        return NOT_FOUND;
    }
    return unlocked_only ? state : 0;
}

static int read_locked(WCHAR *target, PSID sid, const CONSOLE_BINDING *binding)
{
    PCREDENTIALW credential;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &credential)) {
        return GetLastError() == ERROR_NOT_FOUND ? NOT_FOUND : STORE_ERROR;
    }
    int result = NOT_FOUND;
    LOCKED_LEASE_V1 lease;
    if (credential->CredentialBlobSize == sizeof(lease) &&
        credential->Persist == CRED_PERSIST_SESSION) {
        memcpy(&lease, credential->CredentialBlob, sizeof(lease));
        result = recheck_lease_console(sid, binding, FALSE);
        if (result == 0) {
            result = NOT_FOUND;
            if (lease_valid(&lease, binding)) {
                DWORD written = 0;
                if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), lease.key, sizeof(lease.key),
                               &written, NULL) || written != sizeof(lease.key)) {
                    result = STORE_ERROR;
                } else {
                    /* The caller must discard stdout on any failed final check. */
                    result = recheck_lease_console(sid, binding, FALSE) == 0 &&
                             lease_valid(&lease, binding) ? 0 : SCREEN_UNKNOWN;
                }
            }
        }
    }
    SecureZeroMemory(&lease, sizeof(lease));
    SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    CredFree(credential);
    return result;
}

static int save_locked(WCHAR *target, PSID sid, const CONSOLE_BINDING *binding)
{
    BYTE input[LEASE_PREFIX_LENGTH + KEY_LENGTH + 1];
    if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
        return STORE_ERROR;
    }
    size_t size = fread(input, 1, sizeof(input), stdin);
    int result = BAD_ARGUMENT;
    unsigned int minutes = 0;
    if (!ferror(stdin) && size == sizeof(input) - 1 && input[4] == '\n' &&
        valid_key(input + LEASE_PREFIX_LENGTH, KEY_LENGTH)) {
        for (size_t i = 0; i < 4; i++) {
            if (input[i] < '0' || input[i] > '9') {
                minutes = 0;
                break;
            }
            minutes = minutes * 10 + input[i] - '0';
        }
        if (minutes > 0 && minutes <= MAX_LEASE_MINUTES) {
            result = recheck_lease_console(sid, binding, TRUE);
            if (result == NOT_FOUND) {
                result = SCREEN_UNKNOWN;
            }
            if (result == 0) {
                LOCKED_LEASE_V1 lease;
                SecureZeroMemory(&lease, sizeof(lease));
                lease.version = 1;
                lease.session_id = binding->session_id;
                lease.logon_id = binding->logon_id;
                lease.logon_time = binding->logon_time;
                /* Includes time spent suspended and is unaffected by changing wall time. */
                lease.start = GetTickCount64();
                lease.end = lease.start + (ULONGLONG)minutes * MINUTE_MS;
                memcpy(lease.key, input + LEASE_PREFIX_LENGTH, KEY_LENGTH);
                CREDENTIALW credential = {0};
                credential.Type = CRED_TYPE_GENERIC;
                credential.TargetName = target;
                credential.CredentialBlob = (BYTE *)&lease;
                credential.CredentialBlobSize = sizeof(lease);
                /* The OS removes this credential on logoff; it cannot survive a reboot. */
                credential.Persist = CRED_PERSIST_SESSION;
                result = CredWriteW(&credential, 0) ? 0 : STORE_ERROR;
                SecureZeroMemory(&lease, sizeof(lease));
            }
        }
    }
    SecureZeroMemory(input, sizeof(input));
    return result;
}

static int handle_command(int argc, WCHAR **argv, PSID sid)
{
    if (argc < 2) {
        return BAD_ARGUMENT;
    }
    const WCHAR *command = argv[1];
    BOOL lease_check = wcscmp(command, L"check-profile-locked") == 0;
    BOOL lease_read = wcscmp(command, L"read-locked") == 0;
    BOOL lease_save = wcscmp(command, L"save-locked") == 0;
    BOOL lease_remove = wcscmp(command, L"remove-locked") == 0;
    BOOL lease_probe = argc == 2 && wcscmp(command, L"screen-v2") == 0;
    BOOL lease_command = lease_check || lease_read || lease_save || lease_remove || lease_probe;
    CONSOLE_BINDING binding;
    int state = lease_command ? lease_console(sid, &binding) : screen_state(sid);
    /* Revocation releases no secret, so also allow the ordinary unlocked (e.g. RDP) path. */
    if (lease_remove && state == SCREEN_UNKNOWN && screen_state(sid) == 0) {
        state = 0;
    }
    if (lease_probe || (argc == 2 && wcscmp(command, L"screen") == 0) ||
        (state != 0 && !(state == SCREEN_LOCKED && (lease_check || lease_read || lease_remove)))) {
        return state;
    }
    if (argc == 7 && (lease_check || wcscmp(command, L"check-profile") == 0)) {
        for (int i = 2; i < argc; i++) {
            if (!private_path(argv[i], sid, i != 6, i >= 5)) {
                return UNSAFE_DIRECTORY;
            }
        }
        return !lease_check || recheck_lease_console(sid, &binding, FALSE) == 0
            ? 0 : SCREEN_UNKNOWN;
    }
    if (argc != 3 || wcslen(argv[2]) != 64 || wcsspn(argv[2], L"0123456789abcdef") != 64) {
        return BAD_ARGUMENT;
    }

    WCHAR target[104];
    const WCHAR *service = lease_command ? L"dev.agentkeybox.locked-use.v1" : L"dev.agentkeybox.session.v1";
    if (swprintf(target, ARRAYSIZE(target), L"%ls/%ls", service, argv[2]) < 0) {
        return BAD_ARGUMENT;
    }
    if (lease_read) {
        return read_locked(target, sid, &binding);
    }
    if (lease_save) {
        return save_locked(target, sid, &binding);
    }
    if (lease_remove) {
        return CredDeleteW(target, CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND
            ? 0 : STORE_ERROR;
    }
    if (wcscmp(argv[1], L"read") == 0) {
        return read_key(target, sid);
    }
    if (wcscmp(argv[1], L"save") == 0) {
        return save_key(target, sid);
    }
    if (wcscmp(argv[1], L"remove") == 0) {
        return CredDeleteW(target, CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND
            ? 0 : STORE_ERROR;
    }
    return BAD_ARGUMENT;
}

int wmain(int argc, WCHAR **argv)
{
    if (argc == 2 && wcscmp(argv[1], L"locked-use-supported") == 0) {
        return 0;
    }
    TOKEN_USER *user = read_token_user();
    if (!user) {
        return SCREEN_UNKNOWN;
    }
    int result = handle_command(argc, argv, user->User.Sid);
    LocalFree(user);
    return result;
}
