import BetterAuth
import BetterAuthEmailPassword
import BetterAuthUsername
import Foundation
import Testing

private let upstreamURL = ProcessInfo.processInfo.environment["BETTER_AUTH_UPSTREAM_BASE_URL"]
    .flatMap(URL.init(string:))

struct UpstreamBetterAuthContractTests {
    private func makeClient(baseURL: URL, store: InMemorySessionStore) -> BetterAuthClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        let transport = URLSessionTransport(session: URLSession(configuration: configuration))
        return BetterAuthClient(configuration: .init(baseURL: baseURL, storage: .init(key: "upstream"),
                                                     autoRefreshToken: false,
                                                     requestOrigin: baseURL.absoluteString),
                                sessionStore: store, transport: transport,
                                modules: [BetterAuthEmailPasswordModule(), BetterAuthUsernameModule()])
    }

    @Test(.enabled(if: upstreamURL != nil))
    func usernameSignInMaterializesUpstreamToken() async throws {
        let client = try makeClient(baseURL: #require(upstreamURL), store: InMemorySessionStore())
        let username = "user" + UUID().uuidString.prefix(8).lowercased()
        let password = "ContractPassword123!"
        let payload = ["username": username, "email": "\(username)@example.com",
                       "password": password, "name": "Username User"]
        struct Signup: Decodable { let user: BetterAuthSession.User }
        let signup: Signup = try await client.requests.sendJSON(path: "/api/auth/sign-up/email",
                                                                body: payload, requiresAuthentication: false)
        let session = try await client.requireUsername().signIn(.init(username: username, password: password))
        #expect(session.user.id == signup.user.id)
        #expect(session.session.expiresAt != nil)
        #expect(try await client.auth.fetchCurrentSession().user.id == signup.user.id)
        try await client.auth.signOut()
        #expect(await client.auth.currentSession() == nil)
        await client.auth.shutdown()
    }

    @Test(.enabled(if: upstreamURL != nil))
    func emailOTPSignsInAlreadyVerifiedUser() async throws {
        let client = try makeClient(baseURL: #require(upstreamURL), store: InMemorySessionStore())
        let email = "otp-\(UUID().uuidString.lowercased())@example.com"
        struct Capture: Decodable { let otp: String }

        func signIn() async throws -> BetterAuthSession {
            let sent = try await client.auth.requestEmailOTP(.init(email: email, type: .signIn))
            #expect(sent)
            let capture: Capture = try await client.requests.sendJSON(path: "/test/sign-in-code?email=\(email)",
                                                                      requiresAuthentication: false)
            return try await client.auth.signInWithEmailOTP(.init(email: email, otp: capture.otp))
        }

        let first = try await signIn()
        #expect(first.user.emailVerified == true)
        try await client.auth.signOut()
        #expect(await client.auth.currentSession() == nil)

        // Since 1.7.32, verifyEmail cannot sign in an already verified user.
        let second = try await signIn()
        #expect(second.user.id == first.user.id)
        #expect(try await client.auth.fetchCurrentSession().user.id == first.user.id)
        try await client.auth.signOut()
        await client.auth.shutdown()
    }

    @Test(.enabled(if: upstreamURL != nil))
    func emailLifecycleAndPasswordResetAgainstUnmodifiedHandler() async throws {
        let store = InMemorySessionStore()
        let client = try makeClient(baseURL: #require(upstreamURL), store: store)
        let email = "upstream-\(UUID().uuidString.lowercased())@example.com"
        let password = "ContractPassword123!"
        let emails = try client.requireEmailPassword()
        let result = try await emails.signUp(.init(email: email, password: password, name: "Contract User"))
        guard case let .signedIn(signedUp) = result else {
            Issue.record("Default upstream sign-up should materialize its token/user response")
            return
        }
        #expect(signedUp.user.email == email)
        #expect(signedUp.session.expiresAt != nil)
        try await client.auth.signOut()
        #expect(await client.auth.currentSession() == nil)

        let signedIn = try await emails.signIn(.init(email: email, password: password))
        #expect(signedIn.user.id == signedUp.user.id)
        #expect(try await client.auth.fetchCurrentSession().user.id == signedUp.user.id)
        #expect(try await client.auth.refreshSession().user.id == signedUp.user.id)
        #expect(try await emails.reauthenticate(password: password))
        #expect(await client.auth.currentSession()?.session.accessToken == signedIn.session.accessToken)
        #expect(try await client.auth.listSessions().count == 1)

        #expect(try await emails.requestPasswordReset(.init(email: email)))
        struct ResetCapture: Decodable { let token: String }
        let capture: ResetCapture = try await client.requests.sendJSON(path: "/test/reset-token?email=\(email)",
                                                                       requiresAuthentication: false)
        let newPassword = "UpdatedContractPassword123!"
        #expect(try await emails.resetPassword(.init(token: capture.token, newPassword: newPassword)))
        try await client.auth.signOut()
        let newSession = try await emails.signIn(.init(email: email, password: newPassword))
        #expect(newSession.user.id == signedUp.user.id)
        try await client.auth.signOut()
        // A revoked session is returned as HTTP 200 + null by the standard handler.
        try store.saveSession(newSession, for: "upstream")
        _ = try await client.auth.restoreSession()
        await #expect(throws: BetterAuthError.self) { try await client.auth.fetchCurrentSession() }
        #expect(await client.auth.currentSession() == nil)
        #expect(try store.loadSession(for: "upstream") == nil)
        await client.auth.shutdown()
    }
}
