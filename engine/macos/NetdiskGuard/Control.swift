import Foundation
import NetworkExtension
import SystemExtensions

private struct Failure: LocalizedError {
    let errorDescription: String?
    init(_ reason: String) { errorDescription = reason }
}

private struct Unavailable: Error {}

private final class Activation: NSObject, OSSystemExtensionRequestDelegate {
    private var pending: CheckedContinuation<Void, Error>?

    func install(_ identifier: String) async throws {
        try await withCheckedThrowingContinuation { result in
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
            pending = result
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        FileHandle.standardError.write(Data("请在系统设置里确认网盘网络扩展。\n".utf8))
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension old: OSSystemExtensionProperties,
                 withExtension new: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        guard new.bundleIdentifier == old.bundleIdentifier, new.bundleVersion.compare(old.bundleVersion,
                    options: .numeric) == .orderedDescending else { return .cancel }
        return .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed { pending?.resume() }
        else { pending?.resume(throwing: Failure("系统重启后才能完成激活，请届时重新启用。")) }
        pending = nil
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        pending?.resume(throwing: error)
        pending = nil
    }
}

@main
enum Control {
    private static let activation = Activation()

    static func main() async {
        let args = CommandLine.arguments
        guard args.count == 3, ["status", "enable", "recover", "disable"].contains(args[1]),
              GuardProof.valid(args[2]), let app = Bundle.main.bundleIdentifier,
              let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String else {
            FileHandle.standardError.write(Data("请通过 network-domain-engine wired-app 管理网盘保护。\n".utf8))
            exit(64)
        }
        do {
            alarm(args[1] == "enable" ? 115 : (args[1] == "status" ? 6 : 18))
            let result = try await run(args[1], identifier: app + ".provider", nonce: args[2], version: version)
            FileHandle.standardOutput.write(result)
        } catch is Unavailable {
            FileHandle.standardError.write(Data("已登记的网盘过滤或转发服务尚未就绪。\n".utf8))
            exit(75)
        } catch {
            FileHandle.standardError.write(Data("网盘保护检查未通过。\(error.localizedDescription)\n".utf8))
            exit(1)
        }
    }

    private static func filtering(_ filter: NEFilterManager, _ identifier: String) -> Bool {
        guard let config = filter.providerConfiguration else { return false }
        return filter.isEnabled && config.filterSockets && !config.filterPackets
            && !filter.disableEncryptedDNSSettings && config.filterDataProviderBundleIdentifier == identifier
    }

    private static func forwarding(_ proxy: NETransparentProxyManager, _ identifier: String) -> Bool {
        guard let config = proxy.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        return proxy.isEnabled && proxy.isOnDemandEnabled && config.providerBundleIdentifier == identifier
            && config.serverAddress == "127.0.0.1" && proxy.onDemandRules?.count == 1
            && proxy.onDemandRules?.first is NEOnDemandRuleConnect
    }

    private static func challenge(_ session: NETunnelProviderSession, _ nonce: String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(Data(nonce.utf8)) { reply in
                    if let reply, reply.count <= 1024 { continuation.resume(returning: reply) }
                    else { continuation.resume(throwing: Failure("扩展没有返回有效回执。")) }
                }
            } catch { continuation.resume(throwing: error) }
        }
    }

    private static func run(_ command: String, identifier: String, nonce: String, version: String) async throws -> Data {
        if command == "enable" { try await activation.install(identifier) }
        let filter = NEFilterManager.shared()
        try await filter.loadFromPreferences()
        if let saved = filter.providerConfiguration, saved.filterDataProviderBundleIdentifier != identifier {
            throw Failure("已有其他过滤配置，未覆盖。")
        }
        let managers = try await NETransparentProxyManager.loadAllFromPreferences()
        guard managers.count <= 1, managers.allSatisfy({
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
        }) else { throw Failure("透明代理配置不唯一或归属不符。") }
        let proxy = managers.first ?? NETransparentProxyManager()
        if command == "disable" {
            if !managers.isEmpty {
                proxy.isOnDemandEnabled = false
                proxy.isEnabled = false
                try await proxy.saveToPreferences()
                try await proxy.loadFromPreferences()
                guard !proxy.isEnabled && !proxy.isOnDemandEnabled else { throw Failure("转发仍启用，保留直连保护。") }
            }
            if filter.providerConfiguration != nil {
                filter.isEnabled = false
                try await filter.saveToPreferences()
                try await filter.loadFromPreferences()
                guard !filter.isEnabled else { throw Failure("直连保护仍启用。") }
            }
            return Data(nonce.utf8)
        }
        if command != "enable" && (filter.providerConfiguration == nil || managers.isEmpty) {
            throw Failure("已批准的配置缺失，请重新启用。")
        }
        if command == "enable" || command == "recover" {
            if !filtering(filter, identifier) || (command == "recover" && proxy.connection.status == .connected) {
                let config = NEFilterProviderConfiguration()
                config.filterDataProviderBundleIdentifier = identifier
                config.filterSockets = true
                config.filterPackets = false
                filter.localizedDescription = "百度网盘直连保护"
                filter.disableEncryptedDNSSettings = false
                filter.providerConfiguration = config
                filter.isEnabled = true
                try await filter.saveToPreferences()
                try await filter.loadFromPreferences()
            }
            guard filtering(filter, identifier) else { throw Failure("未确认防漏配置，未启动转发。") }
            if !forwarding(proxy, identifier) {
                let tunnel = NETunnelProviderProtocol()
                tunnel.providerBundleIdentifier = identifier
                tunnel.serverAddress = "127.0.0.1"
                proxy.protocolConfiguration = tunnel
                proxy.localizedDescription = "百度网盘有线转发"
                proxy.onDemandRules = [NEOnDemandRuleConnect()]
                proxy.isOnDemandEnabled = true
                proxy.isEnabled = true
                try await proxy.saveToPreferences()
                try await proxy.loadFromPreferences()
            }
            guard forwarding(proxy, identifier) else { throw Failure("转发未启用，保留直连保护。") }
            if [.disconnected, .invalid].contains(proxy.connection.status) {
                try proxy.connection.startVPNTunnel()
            }
        }
        guard filtering(filter, identifier), forwarding(proxy, identifier) else { throw Unavailable() }
        guard let session = proxy.connection as? NETunnelProviderSession else { throw Failure("网盘转发会话类型异常。") }
        let deadline = ProcessInfo.processInfo.systemUptime + (command == "status" ? 0 : 9)
        repeat {
            if session.status == .connected {
                let raw: Data
                do { raw = try await challenge(session, nonce) }
                catch { throw Unavailable() }
                let reply = try JSONDecoder().decode(GuardProof.self, from: raw)
                guard reply.nonce == nonce, reply.provider == identifier, reply.version == version else {
                    throw Failure("扩展回执与本次查询不符。")
                }
                if reply.ready(for: nonce, identifier: identifier, release: version), session.status == .connected {
                    return raw
                }
            }
            if ProcessInfo.processInfo.systemUptime >= deadline { break }
            try await Task.sleep(nanoseconds: 150_000_000)
        } while true
        throw Unavailable()
    }
}
