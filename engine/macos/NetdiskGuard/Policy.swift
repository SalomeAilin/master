import Foundation
import Network
import Security

struct GuardProof: Codable {
    let nonce: String
    let provider: String
    let version: String
    let pid: Int32
    let filter: Bool
    let proxy: Bool
    let listener: UInt16

    static func valid(_ nonce: String) -> Bool {
        nonce.utf8.count == 32 && nonce.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    func ready(for challenge: String, identifier: String, release: String) -> Bool {
        Self.valid(challenge) && nonce == challenge && provider == identifier && version == release
            && pid > 1 && filter && proxy && listener == Netdisk.port.rawValue
    }
}

enum Netdisk {
    static let bundle = "/Applications/BaiduNetdisk.app/Contents/"
    static let team = "LKD5676Y5W"
    static let port: NWEndpoint.Port = 17891
    static let gateway = NWEndpoint.hostPort(host: .ipv4(.loopback), port: port)

    static func signingID(_ value: String) -> Bool {
        let id = value.hasPrefix(team + ".") ? String(value.dropFirst(team.count + 1)) : value
        return id == "com.baidu.netdisk" || id.hasPrefix("com.baidu.netdisk.")
            || id == "netdisk_service" || id == "baidunetdiskhost"
    }

    static func matches(path: String?, identifier: @autoclosure () -> String?,
                        publisher: @autoclosure () -> String?) -> Bool {
        if let path, path.hasPrefix(bundle) { return true }
        guard let id = identifier(), signingID(id) else { return false }
        if let teamID = publisher() { return teamID == team }
        return path == nil
    }

    static func publisher(_ data: Data) -> String? {
        var code: SecCode?
        var binary: SecStaticCode?
        var info: CFDictionary?
        let attributes = [kSecGuestAttributeAudit as String: data] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &binary) == errSecSuccess, let binary,
              SecCodeCopySigningInformation(binary, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                  == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    static func owns(_ data: Data?, hint: String? = nil) -> Bool {
        guard let data, data.count == MemoryLayout<audit_token_t>.size else {
            return matches(path: nil, identifier: hint, publisher: nil)
        }
        var token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        let path = withUnsafeTemporaryAllocation(of: CChar.self, capacity: 4 * Int(MAXPATHLEN)) { path -> String? in
            guard let base = path.baseAddress else { return nil }
            let n = proc_pidpath_audittoken(&token, base, UInt32(path.count))
            return n > 0 ? String(cString: base) : nil
        }
        return matches(path: path,
            identifier: hint ?? SecTaskCreateWithAuditToken(nil, token).flatMap {
                SecTaskCopySigningIdentifier($0, nil) as String?
            }, publisher: publisher(data))
    }

    static func owns(app: Data?, process: Data?, identify: (Data?) -> Bool) -> Bool {
        identify(app) || (process != app && identify(process))
    }

    static func permitSocket(target: Bool, outgoing: Bool, tcp: Bool, remote: @autoclosure () -> NWEndpoint?) -> Bool {
        !target || (outgoing && tcp && remote() == gateway)
    }

    enum Action: Equatable {
        case pass, deny, relay(Data)
    }

    static func action(target: Bool, tcp: Bool, remote: @autoclosure () -> NWEndpoint?) -> Action {
        guard target else { return .pass }
        guard tcp, let endpoint = remote(), case let .hostPort(host, port) = endpoint, port.rawValue != 0
        else { return .deny }
        if endpoint == gateway { return .pass }
        var request = Data([5, 1, 0])
        switch host {
        case .ipv4(let ip):
            guard ip.rawValue.first != 127 else { return .deny }
            request.append(1)
            request.append(ip.rawValue)
        case .name(let name, nil):
            let bytes = name.utf8
            guard (1...253).contains(bytes.count), bytes.allSatisfy({
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
                    || $0 == 45 || $0 == 46
            }) else { return .deny }
            request.append(contentsOf: [3, UInt8(bytes.count)])
            request.append(contentsOf: bytes)
        default:
            return .deny
        }
        request.append(contentsOf: [UInt8(port.rawValue >> 8), UInt8(truncatingIfNeeded: port.rawValue)])
        return .relay(request)
    }
}
