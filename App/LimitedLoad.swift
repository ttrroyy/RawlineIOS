import Foundation

/// A download that is broken off as soon as it passes its limit: URLSession.data(for:) holds the whole answer in memory
/// before its size can be looked at, and an endless one ends the app.
final class LimitedLoad: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let lock = NSLock()
    private var body = Data()
    private var response: URLResponse?
    private var result: Result<(Data, URLResponse), Error>?
    private var waiting: CheckedContinuation<(Data, URLResponse), Error>?

    private init(limit: Int) { self.limit = limit }

    /// The body of an answer other than 2xx is not read: only its status matters.
    static func data(for request: URLRequest, limit: Int) async throws -> (Data, URLResponse) {
        let load = LimitedLoad(limit: limit)
        let session = URLSession(configuration: .default, delegate: load, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                load.wait(continuation)
                task.resume()
            }
        } onCancel: {
            load.finish(.failure(CancellationError()))
            task.cancel()
        }
    }

    private func wait(_ continuation: CheckedContinuation<(Data, URLResponse), Error>) {
        lock.lock()
        let known = result
        if known == nil { waiting = continuation }
        lock.unlock()
        if let known { continuation.resume(with: known) }
    }

    /// The first outcome counts; what the broken-off task says afterwards does not.
    private func finish(_ outcome: Result<(Data, URLResponse), Error>) {
        lock.lock()
        let continuation = waiting
        let first = result == nil
        if first { result = outcome }
        waiting = nil
        lock.unlock()
        if first { continuation?.resume(with: outcome) }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        self.response = response
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            finish(.success((Data(), response)))
            return completionHandler(.cancel)
        }
        if response.expectedContentLength > Int64(limit) {
            finish(.failure(URLError(.dataLengthExceedsMaximum)))
            return completionHandler(.cancel)
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard body.count + data.count <= limit else {
            body = Data()
            finish(.failure(URLError(.dataLengthExceedsMaximum)))
            return dataTask.cancel()
        }
        body.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            finish(.failure(error))
        } else if let response {
            finish(.success((body, response)))
        } else {
            finish(.failure(URLError(.badServerResponse)))
        }
    }
}
