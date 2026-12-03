import Foundation
import IOKit
import Security
#if AKB_ENABLE_LOCKED_USE_PREVIEW
import CoreGraphics
import Darwin
#endif

func activeConsoleSessions() -> [[String: Any]]? {
    let root = IORegistryGetRootEntry(kIOMainPortDefault)
    guard root != 0 else { return nil }
    defer { IOObjectRelease(root) }
    guard let sessions = IORegistryEntryCreateCFProperty(
        root, "IOConsoleUsers" as CFString, kCFAllocatorDefault, 0
    )?.takeRetainedValue() as? [[String: Any]] else { return nil }
    return sessions.filter { $0["kCGSSessionOnConsoleKey"] as? Bool == true }
}

// Both the CLI probes and credential operations must check the physical console.
func checkConsole() {
    guard let active = activeConsoleSessions() else { exit(5) }
    if active.isEmpty { exit(4) }
    guard active.count == 1, let session = active.first else { exit(5) }
    guard session["kCGSSessionUserIDKey"] as? UInt32 == getuid(),
          session["kCGSessionLoginDoneKey"] as? Bool == true else { exit(4) }
    if let locked = session["CGSSessionScreenIsLocked"] {
        guard let value = locked as? Bool else { exit(5) }
        if value { exit(4) }
    }
}

func sessionData(matching query: [String: Any]) -> (OSStatus, Data?) {
    var readQuery = query
    readQuery[kSecReturnData as String] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(readQuery as CFDictionary, &result)
    return (status, result as? Data)
}

#if AKB_ENABLE_LOCKED_USE_PREVIEW
let lockedUseAvailable = true
let leaseMinute: UInt64 = 60_000_000_000
let leaseMaxMinutes: UInt64 = 1440

struct ConsoleLogin: Equatable, Codable {
    let uid: uid_t
    let session: SecuritySessionId
}

struct Lease: Codable {
    let version: Int
    let boot: UUID
    let login: ConsoleLogin
    let start: UInt64
    let end: UInt64
    let key: Data

    func isCurrent() -> Bool {
        // Unlike uptime clocks that pause in sleep, this includes time spent suspended.
        let now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        return start != 0 && start <= now && now < end &&
            end - start <= leaseMaxMinutes * leaseMinute && (end - start) % leaseMinute == 0
    }
}

func bootSession() -> UUID? {
    var bytes = [UInt8](repeating: 0, count: 64)
    var length = bytes.count
    let result = bytes.withUnsafeMutableBytes { buffer in
        sysctlbyname("kern.bootsessionuuid", buffer.baseAddress, &length, nil, 0)
    }
    guard result == 0, length == 37, bytes[36] == 0,
          let text = String(bytes: bytes.prefix(36), encoding: .utf8) else { return nil }
    return UUID(uuidString: text)
}

func securitySession(_ entry: [String: Any]) -> SecuritySessionId? {
    // Newer console records may only carry the audit session ID, not kSCSecuritySessionID.
    if let value = entry["kSCSecuritySessionID"] {
        return value as? SecuritySessionId
    }
    return entry["kCGSSessionAuditIDKey"] as? SecuritySessionId
}

// IOKit alone identifies a UID, not the caller's graphical login. Require the caller's
// graphics and Security sessions to agree with the sole active physical console owner.
func lockedConsole() -> (login: ConsoleLogin, locked: Bool)? {
    var session: SecuritySessionId = 0
    var attributes = SessionAttributeBits(rawValue: 0)
    let uid = getuid()
    // AuthSession.h: callerSecuritySession, sessionHasGraphicAccess, sessionIsRemote.
    guard uid == geteuid(),
          SessionGetInfo(SecuritySessionId.max, &session, &attributes) == errSecSuccess,
          session != 0, session != SecuritySessionId.max,
          (attributes.rawValue & 0x0010) != 0, (attributes.rawValue & 0x1000) == 0,
          let cg = CGSessionCopyCurrentDictionary() as? [String: Any],
          cg["kCGSSessionUserIDKey"] as? uid_t == uid,
          cg["kCGSSessionOnConsoleKey"] as? Bool == true,
          cg["kCGSessionLoginDoneKey"] as? Bool == true,
          securitySession(cg) == session,
          let active = activeConsoleSessions(), active.count == 1, let io = active.first,
          io["kCGSSessionUserIDKey"] as? uid_t == uid,
          io["kCGSessionLoginDoneKey"] as? Bool == true,
          securitySession(io) == session else { return nil }

    // These preview signals can omit the lock marker when unlocked. A present marker
    // must be a boolean, and conflicting observations mean an uncertain transition.
    let marker = "CGSSessionScreenIsLocked"
    let cgLock = cg[marker] as? Bool
    let ioLock = io[marker] as? Bool
    guard cg[marker] == nil || cgLock != nil, io[marker] == nil || ioLock != nil else { return nil }
    if let cgLock, let ioLock, cgLock != ioLock { return nil }
    return (ConsoleLogin(uid: uid, session: session), ioLock ?? cgLock ?? false)
}

func requireLockedConsole(unlockedOnly: Bool = false) -> ConsoleLogin {
    guard let screen = lockedConsole() else { exit(5) }
    if unlockedOnly && screen.locked { exit(4) }
    return screen.login
}

func validLeaseKey(_ key: Data) -> Bool {
    guard key.count == 88, key.suffix(2).allSatisfy({ $0 == 61 }) else { return false }
    return key.prefix(86).allSatisfy {
        (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 43 || $0 == 47
    }
}

func readLeaseInput() -> (minutes: UInt64, key: Data) {
    let length = 4 + 1 + 88
    var input = Data()
    do {
        // Read at most one extra byte to reject trailing bytes without unbounded allocation.
        while input.count <= length,
              let chunk = try FileHandle.standardInput.read(upToCount: length + 1 - input.count),
              !chunk.isEmpty {
            input.append(chunk)
        }
    } catch { exit(70) }
    guard input.count == length, input[4] == 10, input.prefix(4).allSatisfy({ (48...57).contains($0) }),
          let minutes = UInt64(String(decoding: input.prefix(4), as: UTF8.self)),
          (1...leaseMaxMinutes).contains(minutes) else { exit(64) }
    let key = Data(input.dropFirst(5))
    guard validLeaseKey(key) else { exit(64) }
    return (minutes, key)
}
#else
let lockedUseAvailable = false
#endif

let args = CommandLine.arguments
guard args.count >= 2 else { exit(64) }
let verb = args[1]
if args.count == 2 && verb == "locked-use-supported" { exit(lockedUseAvailable ? 0 : 69) }
if args.count == 2 && verb == "screen" {
    checkConsole()
    exit(0)
}
if args.count == 2 && verb == "screen-v2" {
    #if AKB_ENABLE_LOCKED_USE_PREVIEW
    guard let screen = lockedConsole() else { exit(5) }
    exit(screen.locked ? 4 : 0)
    #else
    exit(69)
    #endif
}
guard args.count == 3, args[2].utf8.count == 64,
      args[2].utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
else { exit(64) }

let lockedStore = verb == "read-locked" || verb == "save-locked" || verb == "remove-locked"
if lockedStore && !lockedUseAvailable { exit(69) }
#if AKB_ENABLE_LOCKED_USE_PREVIEW
let login = lockedStore ? requireLockedConsole(unlockedOnly: verb == "save-locked") : nil
#endif
if !lockedStore { checkConsole() }
// The file-based login keychain supports an executable's ACL, including local builds.
// Access must fail rather than bringing up authentication UI for an agent command.
guard SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else { exit(70) }
var keychain: SecKeychain?
guard SecKeychainCopyDefault(&keychain) == errSecSuccess, let keychain else { exit(70) }

let identity: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: lockedStore ? "dev.agentkeybox.locked-use.v1" : "dev.agentkeybox.session.v1",
    kSecAttrAccount as String: args[2],
]
var query = identity
query[kSecMatchSearchList as String] = [keychain]

func saveSessionData(_ data: Data, ensureAllowed: () -> Void) {
    ensureAllowed()
    let value = [kSecValueData as String: data]
    var item = identity
    item[kSecUseKeychain as String] = keychain
    item[kSecValueData as String] = data
    let status = SecItemAdd(item as CFDictionary, nil)
    if status == errSecDuplicateItem {
        let (access, _) = sessionData(matching: query)
        switch access {
        case errSecSuccess:
            ensureAllowed()
            guard SecItemUpdate(query as CFDictionary, value as CFDictionary) == errSecSuccess
            else { exit(70) }
        case errSecInteractionNotAllowed, errSecAuthFailed:
            // An older helper's ACL can survive a value update. An explicit login or unlock
            // supplies a new session, so replace this profile's item with a fresh ACL.
            ensureAllowed()
            guard SecItemDelete(query as CFDictionary) == errSecSuccess else { exit(70) }
            ensureAllowed()
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { exit(70) }
        default:
            exit(70)
        }
    } else if status != errSecSuccess {
        exit(70)
    }
}

switch verb {
case "read":
    let (status, data) = sessionData(matching: query)
    if status == errSecItemNotFound { exit(44) }
    guard status == errSecSuccess, let data else { exit(70) }
    checkConsole()
    FileHandle.standardOutput.write(data)
case "save":
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard data.count == 88, let decoded = Data(base64Encoded: data), decoded.count == 64
    else { exit(64) }
    saveSessionData(data, ensureAllowed: checkConsole)
#if AKB_ENABLE_LOCKED_USE_PREVIEW
case "read-locked":
    guard let login, let boot = bootSession() else { exit(5) }
    let (status, value) = sessionData(matching: query)
    if status == errSecItemNotFound { exit(44) }
    guard status == errSecSuccess else { exit(70) }
    guard let value, value.count <= 512, let lease = try? JSONDecoder().decode(Lease.self, from: value),
          lease.version == 1, lease.boot == boot, lease.login == login, validLeaseKey(lease.key),
          requireLockedConsole() == login, lease.isCurrent() else { exit(44) }
    do {
        try FileHandle.standardOutput.write(contentsOf: lease.key)
    } catch { exit(70) }
    // The caller must discard stdout on any failed final check (including a raced expiration).
    guard lockedConsole()?.login == login, lease.isCurrent() else { exit(5) }
case "save-locked":
    guard let login, let boot = bootSession() else { exit(5) }
    let (minutes, key) = readLeaseInput()
    guard requireLockedConsole(unlockedOnly: true) == login else { exit(5) }
    let start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
    let (end, overflow) = start.addingReportingOverflow(minutes * leaseMinute)
    guard start != 0, !overflow else { exit(5) }
    let lease = Lease(version: 1, boot: boot, login: login, start: start, end: end, key: key)
    guard let data = try? JSONEncoder().encode(lease) else { exit(70) }
    saveSessionData(data) {
        guard requireLockedConsole(unlockedOnly: true) == login, lease.isCurrent() else { exit(5) }
    }
case "remove-locked":
    guard let login, requireLockedConsole() == login else { exit(5) }
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { exit(70) }
#endif
case "remove":
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { exit(70) }
default:
    exit(64)
}
