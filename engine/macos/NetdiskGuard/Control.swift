import Foundation
import NetworkExtension
import SystemExtensions

private struct Failure: LocalizedError {
    let errorDescription: String?
    init(_ reason: String) { errorDescription = reason }
}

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
        print("请在系统设置里确认网盘网络扩展。")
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
        guard args.count == 2, ["status", "enable", "disable"].contains(args[1]),
              let app = Bundle.main.bundleIdentifier else {
            print("NetdiskGuard status | enable | disable")
            exit(64)
        }
        do {
            try await run(args[1], identifier: app + ".provider")
        } catch {
            FileHandle.standardError.write(Data("操作未完成。\(error.localizedDescription) 请检查扩展与过滤配置，保持网盘关闭。\n".utf8))
            exit(1)
        }
    }

    private static func run(_ command: String, identifier: String) async throws {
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
        switch command {
        case "enable":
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
            guard filter.isEnabled, filter.providerConfiguration?.filterSockets == true,
                  filter.providerConfiguration?.filterDataProviderBundleIdentifier == identifier else {
                throw Failure("未确认防漏配置，未启动转发。")
            }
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
            guard proxy.isEnabled, proxy.isOnDemandEnabled,
                  (proxy.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
            else { throw Failure("转发未启用，保留直连保护。") }
            if [.disconnected, .invalid].contains(proxy.connection.status) {
                try proxy.connection.startVPNTunnel()
            }
        case "disable":
            if managers.first != nil {
                proxy.isOnDemandEnabled = false
                proxy.isEnabled = false
                try await proxy.saveToPreferences()
                try await proxy.loadFromPreferences()
                guard !proxy.isEnabled else { throw Failure("转发仍启用，保留直连保护。") }
            }
            if filter.providerConfiguration != nil {
                filter.isEnabled = false
                try await filter.saveToPreferences()
                try await filter.loadFromPreferences()
            }
        default:
            break
        }
        print("过滤配置 \(filter.isEnabled)  转发配置 \(proxy.isEnabled)  转发已连接 \(proxy.connection.status == .connected)")
    }
}
