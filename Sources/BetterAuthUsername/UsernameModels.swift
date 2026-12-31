import BetterAuth

public struct UsernameAvailabilityRequest: Codable, Sendable, Equatable {
    public let username: String
    public init(username: String) {
        self.username = username
    }
}

public struct UsernameAvailabilityResponse: Codable, Sendable, Equatable {
    public let available: Bool
    public init(available: Bool) {
        self.available = available
    }
}

public struct UsernameSignInRequest: Codable, Sendable, Equatable {
    public let username: String
    public let password: String
    public init(username: String, password: String) {
        self.username = username; self.password = password
    }
}

struct UsernameSignInResponse: Decodable {
    let outcome: BetterAuthPluginSessionOutcome

    private enum CodingKeys: String, CodingKey {
        case session, token, user, twoFactorRedirect
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        if try values.decodeIfPresent(Bool.self, forKey: .twoFactorRedirect) == true {
            throw BetterAuthError.requestFailed(statusCode: 403, message: nil,
                                                errorCode: .twoFactorRequired, response: nil)
        }
        if values.contains(.session) {
            outcome = try .signedIn(BetterAuthSession(from: decoder))
            return
        }
        let token = try values.decode(String.self, forKey: .token)
        guard !token.isEmpty else { throw BetterAuthError.invalidResponse }
        outcome = try .token(token, fallbackUser: values.decode(BetterAuthSession.User.self, forKey: .user))
    }
}
