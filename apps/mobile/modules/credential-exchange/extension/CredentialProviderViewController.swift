import AuthenticationServices
import SwiftUI

/// Exists so iOS lists agent-auth as a place other password managers can export to.
///
/// Apple ties that listing to a credential provider extension, the kind of
/// extension that fills passwords. This one fills nothing: agent-auth's logins
/// are in the computer's vault, not on the phone. If someone turns it on under
/// AutoFill & Passwords and picks it, it says so and steps aside.
final class CredentialProviderViewController: ASCredentialProviderViewController {
  override func viewDidLoad() {
    super.viewDidLoad()
    let host = UIHostingController(rootView: Explanation { [weak self] in self?.close() })
    addChild(host)
    host.view.frame = view.bounds
    host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.addSubview(host.view)
    host.didMove(toParent: self)
  }

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {}

  override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
    extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
  }

  override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {}

  /// Shown when the extension is switched on in Settings.
  override func prepareInterfaceForExtensionConfiguration() {}

  private func close() {
    extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
  }
}

private struct Explanation: View {
  let close: () -> Void

  var body: some View {
    VStack(spacing: 16) {
      Text("agent-auth does not fill passwords here")
        .font(.headline)
      Text(
        "It is listed so that other password managers can export logins to it. You can leave it switched off in AutoFill & Passwords."
      )
      .multilineTextAlignment(.center)
      .foregroundStyle(.secondary)
      Button("Close", action: close)
        .buttonStyle(.borderedProminent)
    }
    .padding(32)
  }
}
