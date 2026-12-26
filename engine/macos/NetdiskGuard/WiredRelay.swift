import Foundation
import Network
import NetworkExtension

protocol RelayClient: AnyObject {
    func open(withLocalFlowEndpoint: Network.NWEndpoint?, completionHandler: @escaping (Error?) -> Void)
    func readData(completionHandler: @escaping (Data?, Error?) -> Void)
    func deliver(_ data: Data, completion: @escaping (Error?) -> Void)
    func closeReadWithError(_ error: Error?)
    func closeWriteWithError(_ error: Error?)
}

extension NEAppProxyTCPFlow: RelayClient {
    func deliver(_ data: Data, completion: @escaping (Error?) -> Void) {
        write(data) { completion($0) }
    }
}

final class WiredRelay {
    private let queue: DispatchQueue
    private let client: RelayClient
    private let socket: NWConnection
    private var completion: (() -> Void)?
    private var started = false
    private var opened = false
    private var finishingUpload = false
    private var inputClosed = false
    private var outputClosed = false

    init(queue: DispatchQueue, client: RelayClient, port: Network.NWEndpoint.Port = Netdisk.port) {
        self.queue = queue
        self.client = client
        let params = NWParameters.tcp
        params.requiredInterfaceType = .loopback
        params.preferNoProxies = true
        socket = NWConnection(host: .ipv4(.loopback), port: port, using: params)
    }

    func start(_ request: Data, timeout: TimeInterval = 10, completion: @escaping () -> Void) {
        self.completion = completion
        queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
            if let self, !self.opened { self.stop(POSIXError(.ETIMEDOUT)) }
        }
        socket.stateUpdateHandler = { [weak self] state in
            guard let self, self.completion != nil else { return }
            switch state {
            case .ready where !self.started:
                self.started = true
                self.exchange(Data([5, 1, 0]), count: 2) { [weak self] method in
                    guard let self else { return }
                    guard method == Data([5, 0]) else { return self.stop() }
                    self.exchange(request, count: 10) { [weak self] response in
                        guard let self else { return }
                        guard response.starts(with: [5, 0, 0, 1]) else { return self.stop() }
                        self.client.open(withLocalFlowEndpoint: nil) { [weak self] error in
                            self?.onQueue(error) { tunnel in
                                tunnel.opened = true
                                tunnel.upload()
                                tunnel.download()
                            }
                        }
                    }
                }
            case .failed where self.finishingUpload:
                break
            case .failed(let error), .waiting(let error):
                self.stop(error)
            case .cancelled:
                self.stop()
            default:
                break
            }
        }
        socket.start(queue: queue)
    }

    private func onQueue(_ error: Error?, _ work: @escaping (WiredRelay) -> Void) {
        queue.async { [weak self] in
            guard let self, self.completion != nil else { return }
            if let error { self.stop(error) } else { work(self) }
        }
    }

    private func exchange(_ message: Data, count: Int, next: @escaping (Data) -> Void) {
        socket.send(content: message, completion: .contentProcessed { [weak self] error in
            guard let self, self.completion != nil else { return }
            if let error { return self.stop(error) }
            self.socket.receive(minimumIncompleteLength: count, maximumLength: count) {
                [weak self] bytes, _, _, error in
                guard let self, self.completion != nil else { return }
                guard error == nil, let bytes, bytes.count == count else { return self.stop() }
                next(bytes)
            }
        })
    }

    private func upload() {
        client.readData { [weak self] data, error in
            self?.onQueue(error) { tunnel in
                guard let data, !data.isEmpty else {
                    tunnel.finishingUpload = true
                    tunnel.socket.send(content: nil, contentContext: .finalMessage, isComplete: true,
                        completion: .contentProcessed { [weak tunnel] error in
                            tunnel?.onQueue(error) { $0.halfClose(input: true) }
                        })
                    return
                }
                tunnel.socket.send(content: data, completion: .contentProcessed { [weak tunnel] error in
                    tunnel?.onQueue(error) { $0.upload() }
                })
            }
        }
    }

    private func download() {
        socket.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, eof, error in
            guard let self, self.completion != nil else { return }
            guard let data, !data.isEmpty else {
                if let error { return self.stop(error) }
                return eof ? self.halfClose(input: false) : self.stop()
            }
            self.client.deliver(data) { [weak self] writeError in
                self?.onQueue(writeError ?? error) { tunnel in
                    if eof { tunnel.halfClose(input: false) } else { tunnel.download() }
                }
            }
        }
    }

    private func halfClose(input: Bool) {
        if input {
            inputClosed = true
            client.closeReadWithError(nil)
        } else {
            outputClosed = true
            client.closeWriteWithError(nil)
        }
        if inputClosed && outputClosed { stop(nil) }
    }

    func stop(_ error: Error? = POSIXError(.ECONNREFUSED)) {
        guard let finish = completion else { return }
        completion = nil
        socket.cancel()
        if !inputClosed { client.closeReadWithError(error) }
        if !outputClosed { client.closeWriteWithError(error) }
        finish()
    }
}
