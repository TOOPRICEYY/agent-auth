import AuthenticationServices
import ExpoModulesCore

/// Hands the import screen what another password manager exported to this app.
///
/// iOS runs the exchange: the person starts it in the other app, confirms with
/// Face ID there, and picks agent-auth. This app cannot ask for an export by
/// itself, and nothing passes through a file or the clipboard.
public final class CredentialExchangeModule: Module {
  public func definition() -> ModuleDefinition {
    Name("CredentialExchange")

    Events("onExport")

    OnStartObserving("onExport") {
      PendingExport.shared.listen { [weak self] in self?.sendEvent("onExport") }
    }

    OnStopObserving("onExport") {
      PendingExport.shared.listen(nil)
    }

    Function("isAvailable") { () -> Bool in
      if #available(iOS 26.0, *) { return true }
      return false
    }

    Function("isPending") { () -> Bool in
      PendingExport.shared.isWaiting
    }

    AsyncFunction("receive") { () async throws -> String in
      guard #available(iOS 26.0, *) else { throw TooOldException() }
      guard let token = PendingExport.shared.take() else { throw NothingToImportException() }
      return try await Self.receive(token)
    }
  }

  @available(iOS 26.0, *)
  @MainActor
  private static func receive(_ token: UUID) async throws -> String {
    try ExportReader.json(try await ASCredentialImportManager().importCredentials(token: token))
  }
}

final class TooOldException: Exception, @unchecked Sendable {
  override var reason: String { "Importing from another app needs iOS 26 or later." }
}

final class NothingToImportException: Exception, @unchecked Sendable {
  override var reason: String { "No export is waiting. Start it again in the other app." }
}
