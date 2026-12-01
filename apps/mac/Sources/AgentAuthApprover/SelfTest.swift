import ApproverCore
import CryptoKit
import Foundation
import LocalAuthentication

/// `AgentAuthApprover --self-test`: checks that this Mac's Secure Enclave does
/// what the app relies on, using throwaway keys made for the test.
///
/// It never touches the real approver keys and cannot approve anything, so it
/// is not a way round "no command line that approves". Expect exactly one
/// system prompt; two would mean one touch does not cover both keys.
enum SelfTest {
    static func run() -> Int32 {
        var failures = 0
        func check(_ name: String, _ body: () throws -> Bool) {
            do {
                let ok = try body()
                print((ok ? "ok    " : "FAIL  ") + name)
                if !ok { failures += 1 }
            } catch {
                print("FAIL  \(name): \(error)")
                failures += 1
            }
        }

        print("machine id: \(Platform.machineID.isEmpty ? "(none)" : Platform.machineID)")
        print("secure enclave: \(SecureEnclave.isAvailable ? "available" : "NOT available")")
        print("unlock by: \(EnclaveKeys.strengthAvailable.rawValue)")
        guard SecureEnclave.isAvailable else { return 1 }

        do {
            let access = try EnclaveKeys.accessControl(EnclaveKeys.strengthAvailable)
            let context = LAContext()
            context.localizedReason = "run the agent-auth approver self-test (throwaway keys)"
            let made = (
                try SecureEnclave.P256.Signing.PrivateKey(accessControl: access),
                try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            )
            let keys = EnclaveKeys.Unlocked(
                signing: try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: made.0.dataRepresentation, authenticationContext: context),
                encryption: try SecureEnclave.P256.KeyAgreement.PrivateKey(
                    dataRepresentation: made.1.dataRepresentation, authenticationContext: context),
                context: context)
            let publicSigning = B64U.encode(keys.signing.publicKey.x963Representation)
            let publicEncryption = B64U.encode(keys.encryptionPublicKey)

            check("public keys are 65-byte uncompressed points") {
                keys.signing.publicKey.x963Representation.count == 65 && keys.encryptionPublicKey.count == 65
            }
            let info = Data("self-test".utf8)
            let box = try Sealed.seal(to: publicEncryption, plaintext: Data("vault key".utf8), info: info)
            print("-- a system prompt should appear now, once --")
            check("enclave opens a box sealed to it") {
                try Sealed.open(box, info: info, keys: keys) == Data("vault key".utf8)
            }
            check("a box under another context does not open") {
                (try? Sealed.open(box, info: Data("other".utf8), keys: keys)) == nil
            }
            let object = JSON.object(["hello": .string("world"), "n": .int(1)])
            check("enclave signature is 64 bytes and verifies (no second prompt expected)") {
                let signature = try keys.sign(try object.canonicalData())
                return signature.count == 64
                    && Signing.verify(publicKey: publicSigning, object: object, signature: B64U.encode(signature))
            }
            keys.lock()
            check("after locking, the same keys refuse without a new prompt being answered") {
                let fresh = LAContext()
                fresh.interactionNotAllowed = true
                let locked = try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: made.0.dataRepresentation, authenticationContext: fresh)
                return (try? locked.signature(for: Data("x".utf8))) == nil
            }
        } catch {
            print("FAIL  setup: \(error)")
            failures += 1
        }
        print(failures == 0 ? "self-test passed" : "self-test FAILED (\(failures))")
        return failures == 0 ? 0 : 1
    }
}
