// km-darwin-auth — Key Manager macOS Touch ID & Keychain helper.
//
// Protocol: a single JSON request object is read from stdin (<= 64 KiB) and a
// single JSON response object is written to stdout. Key shares NEVER travel on
// argv or environment variables. The only accepted CLI argument is the
// read-only `--version` flag.
//
// Build (performed on demand by key_manager/macos_helper.py):
//   /usr/bin/swiftc -O -module-cache-path <dir> km-darwin-auth.swift -o km-darwin-auth
//
// Imports are restricted to Apple system frameworks.

import Foundation
import LocalAuthentication
import Security

// MARK: - Constants

enum HelperConst {
    static let version = 1
    static let maxRequestBytes = 65536
    static let shareLength = 32
    static let errSecMissingEntitlementCode: OSStatus = -34018
    static let defaultEnrollLabel = "Key Manager Touch ID"
    static let defaultSessionLabel = "Key Manager Session Share"
    static let modeLAKeychain = "la_keychain"
    static let modeSEDataProtection = "se_data_protection"
    static let tapServiceSuffix = ".tap"
    static let sessionServiceSuffix = ".session"
}

func isTapAccount(_ account: String) -> Bool {
    return account.hasSuffix(":tap")
}

func isSessionAccount(_ account: String) -> Bool {
    return account.hasSuffix(":session") || account.hasPrefix("fido2-session:")
}

// MARK: - Memory hygiene

func zeroData(_ data: inout Data) {
    data.withUnsafeMutableBytes { ptr in
        if let base = ptr.baseAddress {
            _ = memset_s(base, ptr.count, 0, ptr.count)
        }
    }
}

func zeroBytes(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { ptr in
        if let base = ptr.baseAddress {
            _ = memset_s(base, ptr.count, 0, ptr.count)
        }
    }
}

// MARK: - Structured errors

struct HelperFailure: Error {
    let code: String
    let message: String
    let osStatus: Int?

    init(_ code: String, _ message: String, osStatus: Int? = nil) {
        self.code = code
        self.message = message
        self.osStatus = osStatus
    }

    static func invalid(_ message: String) -> HelperFailure {
        return HelperFailure("invalid_request", message)
    }
}

func osStatusMessage(_ status: OSStatus) -> String {
    if let cf = SecCopyErrorMessageString(status, nil) {
        return cf as String
    }
    return "OSStatus \(status)"
}

func failure(fromStatus status: OSStatus, context: String) -> HelperFailure {
    let code: String
    switch status {
    case errSecUserCanceled:
        code = "user_cancelled"
    case errSecInteractionNotAllowed:
        code = "interactive_not_allowed"
    case errSecAuthFailed:
        code = "auth_failed"
    case errSecItemNotFound:
        code = "item_not_found"
    default:
        code = "keychain_error"
    }
    return HelperFailure(code, "\(context): \(osStatusMessage(status))", osStatus: Int(status))
}

func failure(fromLAError error: Error?, context: String) -> HelperFailure {
    guard let nsError = error as NSError? else {
        return HelperFailure("auth_failed", "\(context): authentication did not succeed")
    }
    var code = "auth_failed"
    if nsError.domain == LAErrorDomain, let laCode = LAError.Code(rawValue: nsError.code) {
        switch laCode {
        case .userCancel, .appCancel, .systemCancel:
            code = "user_cancelled"
        case .notInteractive:
            code = "interactive_not_allowed"
        case .biometryLockout:
            code = "biometry_lockout"
        case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
            code = "biometry_not_available"
        case .authenticationFailed:
            code = "auth_failed"
        default:
            code = "auth_failed"
        }
    } else if nsError.domain == NSOSStatusErrorDomain {
        return failure(fromStatus: OSStatus(nsError.code), context: context)
    }
    return HelperFailure(code, "\(context): \(nsError.localizedDescription)", osStatus: nil)
}

// MARK: - Request field helpers

func requireString(_ req: [String: Any], _ key: String) throws -> String {
    guard let value = req[key] as? String, !value.isEmpty else {
        throw HelperFailure.invalid("Missing or empty required field '\(key)'")
    }
    return value
}

func optionalString(_ req: [String: Any], _ key: String, default def: String) throws -> String {
    guard let raw = req[key] else { return def }
    if raw is NSNull { return def }
    guard let value = raw as? String else {
        throw HelperFailure.invalid("Field '\(key)' must be a string")
    }
    return value.isEmpty ? def : value
}

/// Decode a base64 share into a 32-byte Data buffer. Caller must zero it.
func decodeShare(_ b64: String) throws -> Data {
    guard var data = Data(base64Encoded: b64) else {
        throw HelperFailure.invalid("Share is not valid base64")
    }
    if data.count != HelperConst.shareLength {
        zeroData(&data)
        throw HelperFailure.invalid("Decoded share must be exactly 32 bytes")
    }
    return data
}

// MARK: - LocalAuthentication (synchronous wrapper, Swift 6 safe)

final class EvalResultBox: @unchecked Sendable {
    var success = false
    var error: Error?
}

func freshInteractiveContext() -> LAContext {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.interactionNotAllowed = false
    return context
}

/// Blocks until the user completes (or cancels) device-owner authentication.
func evaluateDeviceOwner(_ context: LAContext, reason: String) throws {
    let box = EvalResultBox()
    let semaphore = DispatchSemaphore(value: 0)
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
        box.success = success
        box.error = error
        semaphore.signal()
    }
    semaphore.wait()
    if !box.success {
        throw failure(fromLAError: box.error, context: "User presence verification failed")
    }
}

func biometryName(_ context: LAContext) -> String {
    // Compare raw values to stay SDK/availability agnostic.
    switch context.biometryType.rawValue {
    case 1: return "touch_id"
    case 2: return "face_id"
    case 4: return "optic_id"
    default: return "none"
    }
}

// MARK: - Keychain primitives

func baseQuery(service: String, account: String, dataProtection: Bool) -> [String: Any] {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    if dataProtection {
        query[kSecUseDataProtectionKeychain as String] = true
    }
    return query
}

/// Delete every item matching (service, account) in the selected keychain.
/// Returns the number of deleted items. Missing items / missing entitlement are not errors.
func deleteItems(service: String, account: String, dataProtection: Bool) throws -> Int {
    var count = 0
    // Legacy keychains may delete one match per call; loop with a hard bound.
    for _ in 0..<16 {
        let status = SecItemDelete(baseQuery(service: service, account: account, dataProtection: dataProtection) as CFDictionary)
        if status == errSecSuccess {
            count += 1
            continue
        }
        if status == errSecItemNotFound || status == HelperConst.errSecMissingEntitlementCode {
            return count
        }
        throw failure(fromStatus: status, context: "Keychain delete failed")
    }
    return count
}

/// Store a share in the standard (login) keychain, replacing any existing item.
func storeLegacy(service: String, account: String, label: String, share: Data) throws {
    _ = try deleteItems(service: service, account: account, dataProtection: false)
    var attrs = baseQuery(service: service, account: account, dataProtection: false)
    attrs[kSecAttrLabel as String] = label
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    attrs[kSecValueData as String] = share
    var status = SecItemAdd(attrs as CFDictionary, nil)
    if status == errSecParam {
        // Some file-based keychains reject kSecAttrAccessible; retry without it.
        attrs.removeValue(forKey: kSecAttrAccessible as String)
        status = SecItemAdd(attrs as CFDictionary, nil)
    }
    if status != errSecSuccess {
        throw failure(fromStatus: status, context: "Keychain store failed")
    }
}

/// Attempt to store into the Data Protection keychain guarded by .userPresence.
/// Returns false (without error) when the binary lacks the required entitlement.
func storeDataProtection(service: String, account: String, label: String, share: Data) throws -> Bool {
    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &acErr
    ) else {
        acErr?.release()
        return false
    }
    let deleteStatus = SecItemDelete(baseQuery(service: service, account: account, dataProtection: true) as CFDictionary)
    if deleteStatus == HelperConst.errSecMissingEntitlementCode {
        return false
    }
    var attrs = baseQuery(service: service, account: account, dataProtection: true)
    attrs[kSecAttrLabel as String] = label
    attrs[kSecAttrAccessControl as String] = access
    attrs[kSecValueData as String] = share
    let status = SecItemAdd(attrs as CFDictionary, nil)
    if status == errSecSuccess { return true }
    if status == HelperConst.errSecMissingEntitlementCode { return false }
    throw failure(fromStatus: status, context: "Data Protection keychain store failed")
}

/// Copy a share. Caller must zero the returned buffer.
func copyShare(service: String, account: String, dataProtection: Bool, context: LAContext) throws -> Data {
    var query = baseQuery(service: service, account: account, dataProtection: dataProtection)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = context
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status != errSecSuccess {
        throw failure(fromStatus: status, context: "Keychain read failed")
    }
    guard var data = result as? Data else {
        throw HelperFailure("keychain_error", "Keychain returned no data")
    }
    if data.count != HelperConst.shareLength {
        zeroData(&data)
        throw HelperFailure("keychain_error", "Stored share has unexpected length")
    }
    return data
}

func hasDataProtectionEntitlement() -> Bool {
    guard let task = SecTaskCreateFromSelf(nil) else { return false }
    for name in ["keychain-access-groups", "com.apple.application-identifier", "application-identifier"] {
        if SecTaskCopyValueForEntitlement(task, name as CFString, nil) != nil {
            return true
        }
    }
    return false
}

// MARK: - Actions

func actionProbe() -> [String: Any] {
    let context = LAContext()
    context.interactionNotAllowed = true
    var bioErr: NSError?
    var ownerErr: NSError?
    // canEvaluatePolicy is non-interactive; no policy evaluation (prompt) happens here.
    let canBio = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr)
    let canOwner = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerErr)
    let biometry = biometryName(context)

    // Read-only, non-interactive entitlement probe: Data Protection keychain items
    // guarded by SecAccessControl(.userPresence) require a signed binary carrying
    // keychain-access-groups / application-identifier entitlements. Ad-hoc swiftc
    // builds carry none, so they safely default to "la_keychain". (A dummy
    // SecItemCopyMatching is NOT a reliable signal: it returns errSecItemNotFound
    // even for unentitled ad-hoc binaries, while a later keychain add fails -34018.)
    let dataProtection = hasDataProtectionEntitlement()

    let detail: String
    if canBio {
        switch biometry {
        case "touch_id": detail = "Touch ID ready"
        case "optic_id": detail = "Optic ID ready"
        case "face_id": detail = "Face ID ready"
        default: detail = "Biometric authentication ready"
        }
    } else if canOwner {
        let why = bioErr?.localizedDescription ?? "biometrics unavailable"
        detail = "Biometrics unavailable (\(why)); device-owner authentication (password / Apple Watch) available"
    } else {
        let why = ownerErr?.localizedDescription ?? "device-owner authentication unavailable"
        detail = "No local authentication available: \(why)"
    }

    return [
        "ok": true,
        "helper_version": HelperConst.version,
        "can_evaluate_biometrics": canBio,
        "can_evaluate_device_owner": canOwner,
        "biometry_type": biometry,
        "data_protection_keychain": dataProtection,
        "preferred_helper_mode": dataProtection ? HelperConst.modeSEDataProtection : HelperConst.modeLAKeychain,
        "detail": detail,
    ]
}

func actionEnroll(_ req: [String: Any]) throws -> [String: Any] {
    let service = try requireString(req, "keychain_service")
    let account = try requireString(req, "account")
    if isSessionAccount(account) {
        throw HelperFailure.invalid("Enroll account must not be a session account")
    }
    let label = try optionalString(req, "label", default: HelperConst.defaultEnrollLabel)
    let reason = try requireString(req, "reason")
    let defaultMode = hasDataProtectionEntitlement()
        ? HelperConst.modeSEDataProtection
        : HelperConst.modeLAKeychain
    let requestedMode = try optionalString(req, "helper_mode", default: defaultMode)
    if requestedMode != HelperConst.modeLAKeychain && requestedMode != HelperConst.modeSEDataProtection {
        throw HelperFailure.invalid("Unsupported helper_mode")
    }

    var share: Data
    if let raw = req["share_b64"], !(raw is NSNull) {
        guard let b64 = raw as? String else {
            throw HelperFailure.invalid("Field 'share_b64' must be a string")
        }
        share = try decodeShare(b64)
    } else {
        var bytes = [UInt8](repeating: 0, count: HelperConst.shareLength)
        let rc = SecRandomCopyBytes(kSecRandomDefault, HelperConst.shareLength, &bytes)
        if rc != errSecSuccess {
            zeroBytes(&bytes)
            throw failure(fromStatus: rc, context: "Secure random generation failed")
        }
        share = Data(bytes)
        zeroBytes(&bytes)
    }
    defer { zeroData(&share) }

    // Live user presence BEFORE any keychain write.
    let context = freshInteractiveContext()
    try evaluateDeviceOwner(context, reason: reason)

    let tapService = service + HelperConst.tapServiceSuffix
    var mode = HelperConst.modeLAKeychain
    if requestedMode == HelperConst.modeSEDataProtection {
        if try storeDataProtection(service: tapService, account: account, label: label, share: share) {
            mode = HelperConst.modeSEDataProtection
        }
    }
    if mode == HelperConst.modeLAKeychain {
        try storeLegacy(service: tapService, account: account, label: label, share: share)
    }
    // Remove any pre-hardening item stored in the shared legacy namespace.
    _ = try? deleteItems(service: service, account: account, dataProtection: false)
    if let _ = try? deleteItems(service: service, account: account, dataProtection: true) {}
    return ["ok": true, "share_b64": share.base64EncodedString(), "helper_mode": mode]
}

func actionStoreShare(_ req: [String: Any]) throws -> [String: Any] {
    let service = try requireString(req, "keychain_service")
    let account = try requireString(req, "account")
    if isTapAccount(account) || !isSessionAccount(account) {
        throw HelperFailure.invalid("store-share only accepts session accounts")
    }
    let label = try optionalString(req, "label", default: HelperConst.defaultSessionLabel)
    let b64 = try requireString(req, "share_b64")
    var share = try decodeShare(b64)
    defer { zeroData(&share) }
    let sessionService = service + HelperConst.sessionServiceSuffix
    try storeLegacy(service: sessionService, account: account, label: label, share: share)
    _ = try? deleteItems(service: service, account: account, dataProtection: false)
    return ["ok": true]
}

func actionRequestTap(_ req: [String: Any]) throws -> [String: Any] {
    let service = try requireString(req, "keychain_service")
    let account = try requireString(req, "account")
    if isSessionAccount(account) {
        throw HelperFailure.invalid("request-tap cannot access session accounts")
    }
    let reason = try requireString(req, "reason")
    let mode = try optionalString(req, "helper_mode", default: HelperConst.modeLAKeychain)
    if mode != HelperConst.modeLAKeychain && mode != HelperConst.modeSEDataProtection {
        throw HelperFailure.invalid("Unsupported helper_mode")
    }

    let tapService = service + HelperConst.tapServiceSuffix

    if mode == HelperConst.modeSEDataProtection {
        // Keychain enforces .userPresence itself (Secure Enclave-backed ACL).
        let context = freshInteractiveContext()
        context.localizedReason = reason
        do {
            var share = try copyShare(service: tapService, account: account, dataProtection: true, context: context)
            defer { zeroData(&share) }
            return ["ok": true, "share_b64": share.base64EncodedString(), "helper_mode": mode]
        } catch let err as HelperFailure {
            // Only fall through when this binary lacks Data Protection entitlements.
            if err.osStatus != Int(HelperConst.errSecMissingEntitlementCode) {
                throw err
            }
        }
    }

    // la_keychain: live presence is verified FIRST, then the item is read.
    let context = freshInteractiveContext()
    try evaluateDeviceOwner(context, reason: reason)
    do {
        var share = try copyShare(service: tapService, account: account, dataProtection: false, context: context)
        defer { zeroData(&share) }
        return ["ok": true, "share_b64": share.base64EncodedString(), "helper_mode": HelperConst.modeLAKeychain]
    } catch let err as HelperFailure {
        if err.osStatus != Int(errSecItemNotFound) {
            throw err
        }
        // Migrate legacy-namespace tap item ONLY after live user presence succeeded.
        var legacyShare = try copyShare(service: service, account: account, dataProtection: false, context: context)
        defer { zeroData(&legacyShare) }
        try storeLegacy(service: tapService, account: account, label: HelperConst.defaultEnrollLabel, share: legacyShare)
        _ = try? deleteItems(service: service, account: account, dataProtection: false)
        return ["ok": true, "share_b64": legacyShare.base64EncodedString(), "helper_mode": HelperConst.modeLAKeychain]
    }
}

func actionLoadSession(_ req: [String: Any]) throws -> [String: Any] {
    let service = try requireString(req, "keychain_service")
    let account = try requireString(req, "account")
    if isTapAccount(account) || !isSessionAccount(account) {
        throw HelperFailure("access_denied", "load-session cannot access tap shares")
    }
    let sessionService = service + HelperConst.sessionServiceSuffix
    let context = LAContext()
    context.interactionNotAllowed = true
    do {
        var share = try copyShare(service: sessionService, account: account, dataProtection: false, context: context)
        defer { zeroData(&share) }
        return ["ok": true, "share_b64": share.base64EncodedString()]
    } catch let err as HelperFailure {
        if err.osStatus != Int(errSecItemNotFound) {
            throw err
        }
        // One-time fallback for session shares written before namespace separation (tap accounts blocked above).
        var legacyShare = try copyShare(service: service, account: account, dataProtection: false, context: context)
        defer { zeroData(&legacyShare) }
        return ["ok": true, "share_b64": legacyShare.base64EncodedString()]
    }
}

func actionDelete(_ req: [String: Any]) throws -> [String: Any] {
    let service = try requireString(req, "keychain_service")
    var accounts: [String] = []
    if let list = req["accounts"] {
        guard let arr = list as? [Any] else {
            throw HelperFailure.invalid("Field 'accounts' must be a list of strings")
        }
        for item in arr {
            guard let s = item as? String, !s.isEmpty else {
                throw HelperFailure.invalid("Field 'accounts' must contain non-empty strings")
            }
            accounts.append(s)
        }
    }
    if let single = req["account"], !(single is NSNull) {
        guard let s = single as? String, !s.isEmpty else {
            throw HelperFailure.invalid("Field 'account' must be a non-empty string")
        }
        accounts.append(s)
    }
    if accounts.isEmpty {
        throw HelperFailure.invalid("Missing required field 'account' or 'accounts'")
    }
    let services = [
        service,
        service + HelperConst.tapServiceSuffix,
        service + HelperConst.sessionServiceSuffix,
    ]
    var deleted = 0
    for svc in services {
        for account in accounts {
            deleted += try deleteItems(service: svc, account: account, dataProtection: false)
            // Data Protection keychain: best effort.
            if let dp = try? deleteItems(service: svc, account: account, dataProtection: true) {
                deleted += dp
            }
        }
    }
    return ["ok": true, "deleted_count": deleted]
}

// MARK: - Dispatch & I/O

func dispatch(_ req: [String: Any]) throws -> [String: Any] {
    guard let action = req["action"] as? String, !action.isEmpty else {
        throw HelperFailure.invalid("Missing required field 'action'")
    }
    switch action {
    case "probe": return actionProbe()
    case "enroll": return try actionEnroll(req)
    case "store-share": return try actionStoreShare(req)
    case "request-tap": return try actionRequestTap(req)
    case "load-session": return try actionLoadSession(req)
    case "delete": return try actionDelete(req)
    default: throw HelperFailure.invalid("Unknown action")
    }
}

func errorResponse(_ f: HelperFailure) -> [String: Any] {
    return [
        "ok": false,
        "error_code": f.code,
        "os_status": f.osStatus.map { $0 as Any } ?? NSNull(),
        "error": f.message,
    ]
}

func emit(_ obj: [String: Any]) {
    guard var data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]) else {
        let fallback = "{\"ok\": false, \"error_code\": \"keychain_error\", \"error\": \"Response encoding failed\"}\n"
        FileHandle.standardOutput.write(fallback.data(using: .utf8)!)
        return
    }
    data.append(0x0A)
    FileHandle.standardOutput.write(data)
    zeroData(&data)
}

func readRequest() throws -> [String: Any] {
    var raw = FileHandle.standardInput.readData(ofLength: HelperConst.maxRequestBytes + 1)
    defer { zeroData(&raw) }
    if raw.count > HelperConst.maxRequestBytes {
        throw HelperFailure.invalid("Request exceeds 65536 bytes")
    }
    if raw.isEmpty {
        throw HelperFailure.invalid("Empty request; pass JSON request on stdin")
    }
    guard let obj = try? JSONSerialization.jsonObject(with: raw, options: []),
          let dict = obj as? [String: Any] else {
        throw HelperFailure.invalid("Malformed JSON request")
    }
    return dict
}

func runHelper() -> Int32 {
    let args = CommandLine.arguments
    if args.count > 1 {
        if args.count == 2 && args[1] == "--version" {
            emit(["ok": true, "helper_version": HelperConst.version])
            return 0
        }
        emit(errorResponse(HelperFailure.invalid("Arguments not permitted; pass JSON request on stdin")))
        return 2
    }
    do {
        let req = try readRequest()
        let resp = try dispatch(req)
        emit(resp)
        return 0
    } catch let f as HelperFailure {
        emit(errorResponse(f))
        return f.code == "invalid_request" ? 2 : 1
    } catch {
        emit(errorResponse(HelperFailure("keychain_error", "Unexpected helper error")))
        return 1
    }
}

exit(runHelper())
