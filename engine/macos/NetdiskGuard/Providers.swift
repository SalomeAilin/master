import Foundation
import Network
import NetworkExtension

@objc(NetdiskBarrier)
final class NetdiskBarrier: NEFilterDataProvider {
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
        apply(Self.settings(), completionHandler: completionHandler)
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

    static func settings() -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil,
                          localPrefix: 0, protocol: .any, direction: .outbound)
        ]
        return settings
    }

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        setTunnelNetworkSettings(Self.settings()) { error in
            self.queue.async {
                self.accepting = error == nil
                completionHandler(error)
            }
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.accepting = false
            for relay in Array(self.active.values) { relay.stop(POSIXError(.ECANCELED)) }
            completionHandler()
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
