// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "AgentAuthApprover",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "ApproverCore", targets: ["ApproverCore"]),
        .executable(name: "AgentAuthApprover", targets: ["AgentAuthApprover"]),
    ],
    targets: [
        // Everything that can be tested without a Secure Enclave or a screen:
        // wire formats, sealed boxes, request checks, building decisions.
        .target(name: "ApproverCore"),
        // The menu bar app: Secure Enclave keys, keychain, windows.
        .executableTarget(name: "AgentAuthApprover", dependencies: ["ApproverCore"]),
        .testTarget(name: "ApproverCoreTests", dependencies: ["ApproverCore"]),
    ]
)
