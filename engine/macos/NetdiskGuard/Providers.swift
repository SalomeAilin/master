import Foundation
import Network
import NetworkExtension

final class ProviderReadiness {
    static let shared = ProviderReadiness()
    private let lock = NSLock()
    private var current: UUID?
    private var ready = false

    func start(_ ticket: UUID) {
        lock.withLock {
            current = ticket
            ready = false
        }
    }

    func applied(_ ticket: UUID, success: Bool) {
        lock.withLock {
            if current == ticket { ready = success }
        }
    }

    func stop(_ ticket: UUID) {
        lock.withLock {
            if current == ticket {
                current = nil
                ready = false
            }
        }
    }

    func reply(_ message: Data, accepting: Bool) -> Data? {
        guard message.count == 32, let nonce = String(data: message, encoding: .utf8), GuardProof.valid(nonce) else { return nil }
        let proof = GuardProof(nonce: nonce, provider: Bundle.main.bundleIdentifier ?? "",
            version: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
            pid: getpid(), filter: lock.withLock { ready }, proxy: accepting, listener: Netdisk.port.rawValue)
        return try? JSONEncoder().encode(proof)
    }
}

@objc(NetdiskBarrier)
final class NetdiskBarrier: NEFilterDataProvider {
    private var ticket = UUID()
    static func settings() -> NEFilterSettings {
        let loopback: [(Network.NWEndpoint.Host, Int)] = [(.ipv4(.loopback), 8), (.ipv6(.loopback), 128)]
        let rules = loopback.map { host, prefix in
            let rule = NENetworkRule(remoteNetworkEndpoint: .hostPort(host: host, port: .any),
                remotePrefix: prefix, localNetworkEndpoint: nil, localPrefix: 0,
                protocol: .any, direction: .any)
            return NEFilterRule(networkRule: rule, action: .filterData)
        }
        return NEFilterSettings(rules: rules, defaultAction: .filterData)
    }

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let epoch = UUID()
        ticket = epoch
        ProviderReadiness.shared.start(epoch)
        apply(Self.settings()) { error in
            ProviderReadiness.shared.applied(epoch, success: error == nil)
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        ProviderReadiness.shared.stop(ticket)
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow else { return .allow() }
        let target = Netdisk.owns(app: flow.sourceAppAuditToken, process: flow.sourceProcessAuditToken,
                                  identify: { Netdisk.owns($0) })
        let tcp = socket.socketFamily == AF_INET && socket.socketType == SOCK_STREAM
            && socket.socketProtocol == IPPROTO_TCP
        let permit = Netdisk.permitSocket(target: target, outgoing: flow.direction == .outbound,
            tcp: tcp, remote: socket.remoteFlowEndpoint)
        return permit ? .allow() : .drop()
    }
}

@objc(NetdiskProxy)
final class NetdiskProxy: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    private let queue = DispatchQueue(label: "netdisk.wired.tcp")
    private var active = [ObjectIdentifier: WiredRelay]()
    private var accepting = false
    private var generation = UUID()

    static func settings() -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil,
                          localPrefix: 0, protocol: .any, direction: .outbound)
        ]
        return settings
    }

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        let epoch = UUID()
        queue.sync {
            generation = epoch
            accepting = false
        }
        setTunnelNetworkSettings(Self.settings()) { error in
            self.queue.async {
                guard self.generation == epoch else { return completionHandler(POSIXError(.ECANCELED)) }
                self.accepting = error == nil
                completionHandler(error)
            }
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.generation = UUID()
            self.accepting = false
            for relay in Array(self.active.values) { relay.stop(POSIXError(.ECANCELED)) }
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            completionHandler?(ProviderReadiness.shared.reply(messageData, accepting: self.accepting))
        }
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint: Network.NWEndpoint) -> Bool {
        handleNewFlow(flow)
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let meta = flow.metaData
        let target = Netdisk.owns(meta.sourceAppAuditToken, hint: meta.sourceAppSigningIdentifier)
        let tcp = flow as? NEAppProxyTCPFlow
        switch Netdisk.action(target: target, tcp: tcp != nil, remote: tcp?.remoteFlowEndpoint) {
        case .pass:
            return false
        case .deny:
            Self.deny(flow)
        case .relay(let request):
            let accepted = queue.sync {
                guard accepting, let tcp, active.count < 512 else { return false }
                let id = ObjectIdentifier(tcp)
                let relay = WiredRelay(queue: queue, client: tcp)
                active[id] = relay
                relay.start(request) { [weak self] in self?.active.removeValue(forKey: id) }
                return true
            }
            if !accepted { Self.deny(flow) }
        }
        return true
    }

    private static func deny(_ flow: NEAppProxyFlow) {
        let error = POSIXError(.EACCES)
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
    }
}

#if !OFFLINE_TEST
@main
enum NetdiskExtension {
    static func main() {
        autoreleasepool { NEProvider.startSystemExtensionMode() }
        dispatchMain()
    }
}
#endif
