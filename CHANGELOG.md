# Changelog

## 0.1.0

- Initial release
- `Client::detect()` for text analysis
- Support for string and array input
- Dot-notation response access via `ResponseObject`
- Full error hierarchy (Authentication, BadRequest, Permission, RateLimit, InternalServer, Connection, Timeout)
- Retry logic with exponential backoff for 429/5xx errors
- Rate limit header parsing
- Security: API key redacted from debug output, SSL verification, redirect blocking
