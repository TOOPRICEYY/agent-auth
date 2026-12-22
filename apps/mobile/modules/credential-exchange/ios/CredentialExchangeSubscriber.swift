import AuthenticationServices
import ExpoModulesCore

/// iOS opens the app with this activity when agent-auth is picked in another app's Export.
public final class CredentialExchangeSubscriber: ExpoAppDelegateSubscriber {
  public func application(
    _ application: UIApplication,
    continue userActivity: NSUserActivity,
    restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
  ) -> Bool {
    guard #available(iOS 26.0, *),
      userActivity.activityType == ASCredentialExchangeActivity,
      let token = userActivity.userInfo?[ASCredentialImportToken] as? UUID
    else { return false }
    PendingExport.shared.offer(token)
    return true
  }
}
