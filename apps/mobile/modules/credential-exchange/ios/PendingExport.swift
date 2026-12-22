import Foundation

/// The token of an export that opened the app and has not been read yet.
///
/// The token arrives before JavaScript is running when the export starts the
/// app, so it waits here. It is only a claim ticket: the logins themselves
/// are fetched when the import screen asks.
final class PendingExport: @unchecked Sendable {
  static let shared = PendingExport()

  private let lock = NSLock()
  private var token: UUID?
  private var listener: (() -> Void)?

  func offer(_ token: UUID) {
    lock.lock()
    self.token = token
    let tell = listener
    lock.unlock()
    tell?()
  }

  /// Each token works once, so it is gone from here once taken.
  func take() -> UUID? {
    lock.lock()
    defer { lock.unlock() }
    defer { token = nil }
    return token
  }

  var isWaiting: Bool {
    lock.lock()
    defer { lock.unlock() }
    return token != nil
  }

  func listen(_ listener: (() -> Void)?) {
    lock.lock()
    defer { lock.unlock() }
    self.listener = listener
  }
}
