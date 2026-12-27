import Foundation
import Network
import NetworkExtension

private typealias Endpoint = Network.NWEndpoint
private let destination = Endpoint.hostPort(host: "203.0.113.25", port: 443)
private let request = Data([5, 1, 0, 1, 203, 0, 113, 25, 1, 187])
private let reply = Data([5, 0, 0, 1, 192, 0, 2, 2, 1, 1])

private func check(_ condition: @autoclosure () -> Bool, line: Int = #line) {
    guard condition() else {
        FileHandle.standardError.write(Data("NetdiskGuard failed at line \(line)\n".utf8))
        exit(1)
    }
}

private func readiness() {
    let state = ProviderReadiness()
    let nonce = "0123456789abcdef0123456789abcdef"
    let query = Data(nonce.utf8)
    func proof(_ accepting: Bool = true) -> GuardProof {
        guard let data = state.reply(query, accepting: accepting),
              let value = try? JSONDecoder().decode(GuardProof.self, from: data) else { exit(1) }
        return value
    }
    for invalid in [Data(), Data(nonce.uppercased().utf8), Data(nonce.dropFirst().utf8),
                    Data(repeating: 255, count: 32), query + Data([0])] {
        check(state.reply(invalid, accepting: true) == nil)
    }
    let first = UUID(), second = UUID()
    check(!proof().filter)
    state.start(first)
    check(!proof().filter)
    state.applied(first, success: false)
    check(!proof().filter)
    state.start(second)
    state.applied(first, success: true)
    check(!proof().filter)
    state.applied(second, success: true)
    state.stop(first)
    let current = proof()
    check(current.pid == getpid() && current.filter && current.proxy && current.listener == 17891)
    check(current.ready(for: nonce, identifier: current.provider, release: current.version))
    check(!current.ready(for: String(nonce.reversed()), identifier: current.provider, release: current.version))
    check(!current.ready(for: nonce, identifier: "other", release: current.version))
    check(!current.ready(for: nonce, identifier: current.provider, release: "old"))
    check(!proof(false).ready(for: nonce, identifier: current.provider, release: current.version))
    state.stop(second)
    state.applied(second, success: true)
    check(!proof().filter)
    print("PASS readiness rejects stale callbacks, missing providers and stale replies")
}

private func attribution() {
    for id in ["com.baidu.netdisk", "com.baidu.netdisk.helper", "com.baidu.netdisk.helper.GPU",
               "com.baidu.netdisk.helper.Renderer", "com.baidu.netdisk.helper.Plugin",
               "com.baidu.netdisk.loginhelper", "com.baidu.netdisk.FinderSync",
               "com.baidu.netdisk.imageviewer", "netdisk_service", "baidunetdiskhost"] {
        check(Netdisk.matches(path: nil, identifier: id, publisher: Netdisk.team))
        check(Netdisk.owns(nil, hint: Netdisk.team + "." + id))
        check(!Netdisk.matches(path: nil, identifier: id, publisher: "OTHER"))
    }
    for other in ["com.baidu.netdisk2", "com.baidu.search", "com.baidu.netdiskhelper",
                  "python3", "netdisk_service_old", "org.networksplit.NetdiskGuard.provider"] {
        check(!Netdisk.matches(path: nil, identifier: other, publisher: Netdisk.team))
    }
    check(Netdisk.matches(path: Netdisk.bundle + "Frameworks/python3", identifier: "python3", publisher: nil))
    check(!Netdisk.matches(path: "/tmp/netdisk_service", identifier: "netdisk_service", publisher: nil))
    check(!Netdisk.matches(path: "/Applications/BaiduNetdisk.app.bak/Contents/helper", identifier: nil, publisher: nil))
    check(!Netdisk.owns(Data([1, 2])))
    check(Netdisk.owns(Data([1, 2]), hint: "com.baidu.netdisk.helper"))
    let app = Data([7]), service = Data([8])
    check(Netdisk.owns(app: app, process: service) { $0 == service })
    check(Netdisk.owns(app: app, process: service) { $0 == app })
    check(Netdisk.owns(app: nil, process: service) { $0 == service })
    check(!Netdisk.owns(app: app, process: service) { _ in false })
    var count = 0
    check(!Netdisk.owns(app: app, process: app) { _ in count += 1; return false })
    check(count == 1)
    print("PASS app and helper identity, delegated sockets, unrelated apps")
}

private func policy() {
    let filter = NetdiskBarrier.settings()
    check(filter.defaultAction == .filterData && filter.rules.count == 2)
    check(filter.rules.map { $0.networkRule.matchRemotePrefix } == [8, 128])
    check(filter.rules.allSatisfy { $0.action == .filterData })
    let proxy = NetdiskProxy.settings()
    check(proxy.dnsSettings == nil && proxy.proxySettings == nil)
    check(proxy.includedNetworkRules?.count == 1)
    check(proxy.includedNetworkRules?.first?.matchDirection == .outbound)
    check(NSClassFromString("NetdiskBarrier") == NetdiskBarrier.self)
    check(NSClassFromString("NetdiskProxy") == NetdiskProxy.self)
    let gateway = Endpoint.hostPort(host: "127.0.0.1", port: 17891)
    for remote in [nil, gateway, .hostPort(host: "127.0.0.1", port: 17890),
                   .hostPort(host: "127.0.0.2", port: 17891), .hostPort(host: "::1", port: 17891),
                   .hostPort(host: "2001:db8::2", port: 443), .hostPort(host: "::ffff:127.0.0.1", port: 17891),
                   .hostPort(host: "203.0.113.2", port: 19302), .hostPort(host: "203.0.113.2", port: 61905),
                   .hostPort(host: "invalid\0host", port: 1234), destination] as [Endpoint?] {
        for tcp in [false, true] {
            for outgoing in [false, true] {
                check(Netdisk.permitSocket(target: false, outgoing: outgoing, tcp: tcp, remote: remote))
                check(Netdisk.permitSocket(target: true, outgoing: outgoing, tcp: tcp, remote: remote)
                    == (remote == gateway && tcp && outgoing))
            }
            check(Netdisk.action(target: false, tcp: tcp, remote: remote) == .pass)
            let action = Netdisk.action(target: true, tcp: tcp, remote: remote)
            if !tcp || remote == nil { check(action == .deny) }
            else if remote == gateway { check(action == .pass) }
            else if case .hostPort(.ipv4(let ip), _) = remote, ip.rawValue.first != 127 {
                guard case .relay = action else { exit(1) }
            } else { check(action == .deny) }
        }
    }
    check(Netdisk.action(target: true, tcp: true, remote: destination) == .relay(request))
    let name = Endpoint.hostPort(host: "pan.test", port: 80)
    check(Netdisk.action(target: true, tcp: true, remote: .hostPort(host: "pan.test", port: .any)) == .deny)
    check(Netdisk.action(target: true, tcp: true, remote: .hostPort(host: "pan.test", port: 17891)) != .pass)
    check(Netdisk.action(target: true, tcp: true, remote: name) ==
        .relay(Data([5, 1, 0, 3, 8]) + Data("pan.test".utf8) + Data([0, 80])))
    print("PASS filter and redirect settings, strict gateway, UDP, IPv6, other apps, SOCKS targets")
}

private final class Client: RelayClient {
    var slow = false
    let firstChunk = DispatchSemaphore(value: 0)
    var opened = 0
    var errors = 0
    var closed = 0
    var sent = false
    var received = Data()
    func open(withLocalFlowEndpoint: Endpoint?, completionHandler: @escaping (Error?) -> Void) {
        opened += 1
        completionHandler(nil)
    }
    func readData(completionHandler: @escaping (Data?, Error?) -> Void) {
        completionHandler(sent ? Data() : Data("first".utf8), nil)
        sent = true
    }
    func deliver(_ data: Data, completion: @escaping (Error?) -> Void) {
        received.append(data)
        firstChunk.signal()
        if slow {
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.03) { completion(nil) }
        } else {
            completion(nil)
        }
    }
    func closeReadWithError(_ error: Error?) { close(error) }
    func closeWriteWithError(_ error: Error?) { close(error) }
    private func close(_ error: Error?) {
        if error != nil { errors += 1 }
        closed += 1
    }
}

private enum Scenario: CaseIterable {
    case success, slowConsumer, reset, noListener, noReply, badMethod, wiredDown, badAddress, shortReply, shutdown
}

private func testRelay(_ scenario: Scenario) {
    let success = scenario == .success || scenario == .slowConsumer
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    check(listener >= 0)
    defer { close(listener) }
    var local = sockaddr_in()
    local.sin_family = sa_family_t(AF_INET)
    local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    local.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    var size = socklen_t(local.sin_len)
    withUnsafeMutablePointer(to: &local) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            check(bind(listener, $0, size) == 0)
            check(getsockname(listener, $0, &size) == 0)
        }
    }
    if scenario != .noListener { check(listen(listener, 1) == 0) }
    let client = Client()
    client.slow = scenario == .slowConsumer || scenario == .reset
    let queue = DispatchQueue(label: "test.wired")
    let finished = DispatchSemaphore(value: 0)
    let port = Endpoint.Port(rawValue: UInt16(bigEndian: local.sin_port))!
    let relay = WiredRelay(queue: queue, client: client, port: port)
    queue.async {
        relay.start(request, timeout: scenario == .noReply ? 0.5 : 3) { finished.signal() }
    }
    var peer: Int32 = -1
    defer { if peer >= 0 { close(peer) } }
    if scenario != .noListener {
        var wait = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        check(poll(&wait, 1, 3000) == 1)
        peer = accept(listener, nil, nil)
        check(peer >= 0)
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        check(setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        func receive(_ count: Int) -> Data {
            var buffer = Data(count: count)
            let n = buffer.withUnsafeMutableBytes { recv(peer, $0.baseAddress, count, MSG_WAITALL) }
            check(n >= 0)
            return buffer.prefix(n)
        }
        func sendBytes(_ data: Data) {
            check(data.withUnsafeBytes { send(peer, $0.baseAddress, $0.count, 0) } == data.count)
        }
        check(receive(3) == Data([5, 1, 0]))
        switch scenario {
        case .shutdown:
            queue.async { relay.stop(); relay.stop() }
        case .noReply:
            break
        case .badMethod:
            sendBytes(Data([5, 255]))
        default:
            sendBytes(Data([5, 0]))
            check(receive(request.count) == request)
            switch scenario {
            case .success, .slowConsumer, .reset:
                sendBytes(reply.prefix(3))
                sendBytes(reply.dropFirst(3) + Data("data".utf8))
                check(receive(5) == Data("first".utf8))
                check(receive(1).isEmpty)
                if scenario == .reset {
                    check(client.firstChunk.wait(timeout: .now() + 3) == .success)
                    var opt = linger(l_onoff: 1, l_linger: 0)
                    check(setsockopt(peer, SOL_SOCKET, SO_LINGER, &opt, socklen_t(MemoryLayout<linger>.size)) == 0)
                    check(close(peer) == 0)
                    peer = -1
                    break
                }
                sendBytes(Data("after-fin".utf8))
                check(shutdown(peer, SHUT_WR) == 0)
            case .wiredDown:
                sendBytes(Data([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
            case .badAddress:
                sendBytes(Data([5, 0, 0, 4, 0, 0, 0, 0, 0, 0]))
            case .shortReply:
                sendBytes(reply.prefix(5))
                check(shutdown(peer, SHUT_WR) == 0)
            default:
                exit(1)
            }
        }
    }
    check(finished.wait(timeout: .now() + 5) == .success)
    queue.sync {
        print("loopback \(scenario) opened=\(client.opened) errors=\(client.errors) bytes=\(client.received.count)")
        check(client.closed == 2)
        if scenario == .reset {
            check(client.errors > 0 && client.opened == 1 && client.sent)
            check(client.received == Data("data".utf8))
        } else {
            check(client.errors == (success ? 0 : 2))
            check(client.opened == (success ? 1 : 0))
            check(client.sent == success)
            check(client.received == (success ? Data("dataafter-fin".utf8) : Data()))
        }
        check(finished.wait(timeout: .now()) == .timedOut)
    }
}

private func testRust(_ port: Endpoint.Port) {
    check(port.rawValue > 1024 && port != 17890 && port != Netdisk.port)
    for endpoint in [destination, .hostPort(host: "protected.test", port: 443)] {
        guard case .relay(let connect) = Netdisk.action(target: true, tcp: true, remote: endpoint)
        else { exit(1) }
        let queue = DispatchQueue(label: "test.rust")
        let client = Client()
        let done = DispatchSemaphore(value: 0)
        let relay = WiredRelay(queue: queue, client: client, port: port)
        queue.async { relay.start(connect) { done.signal() } }
        check(done.wait(timeout: .now() + 5) == .success)
        queue.sync {
            check(client.opened == 0 && !client.sent && client.received.isEmpty)
            check(client.closed == 2 && client.errors == 2)
        }
    }
    print("PASS Rust listener rejected IP and hostname before sending payload")
}

@main
private enum Checks {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        readiness()
        attribution()
        policy()
        DispatchQueue.concurrentPerform(iterations: Scenario.allCases.count) { i in
            testRelay(Scenario.allCases[i])
        }
        if CommandLine.arguments.count > 1 {
            guard let port = Endpoint.Port(CommandLine.arguments[1]) else { exit(1) }
            testRust(port)
        }
    }
}
