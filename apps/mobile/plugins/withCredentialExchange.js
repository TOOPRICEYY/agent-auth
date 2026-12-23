/**
 * Adds the credential provider extension that makes iOS offer agent-auth as a
 * destination in other password managers' Export (modules/credential-exchange).
 *
 * `ios/` is generated, so the extension's target has to be added on every
 * `expo prebuild`. The extension's sources live in the module; this copies
 * them in and wires up the Xcode project, the entitlement both targets need
 * and the activity type iOS opens the app with.
 */
const fs = require("node:fs");
const path = require("node:path");
const { withDangerousMod, withEntitlementsPlist, withInfoPlist, withXcodeProject } = require("expo/config-plugins");

const NAME = "CredentialExchangeExtension";
const SOURCE = "CredentialProviderViewController.swift";
const ENTITLEMENT = "com.apple.developer.authentication-services.autofill-credential-provider";
// iOS opens the app with the first. Apple's setup instructions for Info.plist name
// the second, and Bitwarden's app declares that one. Listing both costs nothing.
const ACTIVITIES = ["ASCredentialExchangeActivity", "ASCredentialExchangeActivityType"];
const FROM = path.join(__dirname, "..", "modules", "credential-exchange", "extension");

const bundleId = (config) => `${config.ios.bundleIdentifier}.credential-exchange`;

function withAppSettings(config) {
  config = withEntitlementsPlist(config, (c) => {
    c.modResults[ENTITLEMENT] = true;
    return c;
  });
  return withInfoPlist(config, (c) => {
    const types = c.modResults.NSUserActivityTypes ?? [];
    c.modResults.NSUserActivityTypes = [...new Set([...types, ...ACTIVITIES])];
    return c;
  });
}

function withExtensionFiles(config) {
  return withDangerousMod(config, [
    "ios",
    (c) => {
      const to = path.join(c.modRequest.platformProjectRoot, NAME);
      fs.mkdirSync(to, { recursive: true });
      for (const file of [SOURCE, "Info.plist"]) fs.copyFileSync(path.join(FROM, file), path.join(to, file));
      fs.writeFileSync(
        path.join(to, `${NAME}.entitlements`),
        `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>${ENTITLEMENT}</key>
	<true/>
</dict>
</plist>
`,
      );
      return c;
    },
  ]);
}

function withExtensionTarget(config) {
  return withXcodeProject(config, (c) => {
    const project = c.modResults;
    if (project.pbxTargetByName(NAME)) return c; // a second prebuild without --clean

    // addTarget only writes a target dependency if these sections exist, and a fresh project has none.
    const { objects } = project.hash.project;
    objects.PBXTargetDependency ??= {};
    objects.PBXContainerItemProxy ??= {};

    const target = project.addTarget(NAME, "app_extension", NAME, bundleId(c));
    project.addBuildPhase([SOURCE], "PBXSourcesBuildPhase", "Sources", target.uuid);
    project.addBuildPhase([], "PBXFrameworksBuildPhase", "Frameworks", target.uuid);
    project.addBuildPhase([], "PBXResourcesBuildPhase", "Resources", target.uuid);
    const group = project.addPbxGroup([SOURCE, "Info.plist", `${NAME}.entitlements`], NAME, NAME);
    project.addToPbxGroup(group.uuid, project.getFirstProject().firstProject.mainGroup);

    const lists = project.pbxXCConfigurationList();
    const ids = lists[project.pbxNativeTargetSection()[target.uuid].buildConfigurationList].buildConfigurations.map((b) => b.value);
    const configurations = project.pbxXCBuildConfigurationSection();
    for (const id of ids) {
      Object.assign(configurations[id].buildSettings, {
        PRODUCT_NAME: `"$(TARGET_NAME)"`,
        PRODUCT_BUNDLE_IDENTIFIER: `"${bundleId(c)}"`,
        INFOPLIST_FILE: `"${NAME}/Info.plist"`,
        CODE_SIGN_ENTITLEMENTS: `"${NAME}/${NAME}.entitlements"`,
        CODE_SIGN_STYLE: "Automatic",
        GENERATE_INFOPLIST_FILE: "NO",
        // Older systems have no Credential Exchange; the app itself still runs there.
        IPHONEOS_DEPLOYMENT_TARGET: "26.0",
        TARGETED_DEVICE_FAMILY: `"1"`,
        SWIFT_VERSION: "5.0",
        APPLICATION_EXTENSION_API_ONLY: "YES",
        SKIP_INSTALL: "YES",
        ...(c.ios.appleTeamId ? { DEVELOPMENT_TEAM: c.ios.appleTeamId } : {}),
      });
    }
    return c;
  });
}

/**
 * The App Store wants the same version and build number in the app and its
 * extensions. Expo writes app.json's into the app's Info.plist but leaves the
 * template's 1.0 in the project's settings, so both targets are set here, on
 * every prebuild.
 */
function withSameVersions(config) {
  return withXcodeProject(config, (c) => {
    for (const { buildSettings } of Object.values(c.modResults.pbxXCBuildConfigurationSection())) {
      if (!buildSettings?.PRODUCT_BUNDLE_IDENTIFIER) continue; // the project's own defaults, or a comment
      buildSettings.MARKETING_VERSION = `"${c.version ?? "1.0.0"}"`;
      buildSettings.CURRENT_PROJECT_VERSION = `"${c.ios.buildNumber ?? "1"}"`;
    }
    return c;
  });
}

// Mods run last to first, so the versions are set once the target is there.
module.exports = (config) => withExtensionTarget(withSameVersions(withExtensionFiles(withAppSettings(config))));
