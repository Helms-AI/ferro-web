import Foundation

public enum SecretRedactor {
    private static let patterns: [(regex: NSRegularExpression, template: String)] = {
        let defs: [(String, String, NSRegularExpression.Options)] = [
            (#"https?://[^/\s:@]+:[^/\s@]+@"#, "https://[REDACTED]@", [.caseInsensitive]),
            (#"(?i)\bBearer\s+[^\s"',;&}\])]+"#, "Bearer [REDACTED]", []),
            (#"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}"#, "Basic [REDACTED]", []),
            (#"(?i)(?:x-api-key|anthropic-api-key)\s*[:=]\s*[^\s"',;&}\])]+"#, "[REDACTED]", []),
            (#"(?i)(oauth_token|access_token|refresh_token|api_key|client_secret)=[^\s"',;&}\])]+"#, "$1=[REDACTED]", []),
            (#"(?i)"(access_token|refresh_token|id_token|client_secret|api_key|code_verifier)"\s*:\s*"(?:[^"\\]|\\.)*""#, #""$1":"[REDACTED]""#, []),
            (#"\b(?:sk-[A-Za-z0-9_\-]+|ghp_[A-Za-z0-9_]+|gho_[A-Za-z0-9_]+|ghu_[A-Za-z0-9_]+|ghs_[A-Za-z0-9_]+|ghr_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|figd_[A-Za-z0-9_\-]+|xox[bp]-[A-Za-z0-9\-]+|AKIA[0-9A-Z]{16})\b"#, "[REDACTED]", []),
        ]
        return defs.compactMap { pat, tmpl, opts in
            guard let regex = try? NSRegularExpression(pattern: pat, options: opts) else { return nil }
            return (regex, tmpl)
        }
    }()

    public static func redact(_ input: String) -> String {
        var output = input
        for entry in patterns {
            let range = NSRange(output.startIndex..<output.endIndex, in: output)
            output = entry.regex.stringByReplacingMatches(in: output, options: [], range: range, withTemplate: entry.template)
        }
        return output
    }

    public static func looksLikeSecret(_ input: String) -> Bool {
        let checkPrefixes = [
            "Bearer ", "Basic ", "access_token=", "refresh_token=",
            "client_secret=", "oauth_token=", "api_key=",
        ]
        for prefix in checkPrefixes {
            var searchStart = input.startIndex
            while let range = input.range(of: prefix, range: searchStart..<input.endIndex) {
                let tail = input[range.upperBound...]
                if !tail.hasPrefix("[REDACTED]") {
                    return true
                }
                searchStart = range.upperBound
            }
        }
        let tokenMarkers = [
            "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
            "github_pat_", "figd_", "xoxb-", "xoxp-", "AKIA",
        ]
        return tokenMarkers.contains { input.contains($0) }
    }
}
