// 票据（JWT）校验：自建 issuer 签发，RS256 验签，离线校验 + jti 防重放。
#ifndef CROSSDESK_TICKET_VERIFIER_H_
#define CROSSDESK_TICKET_VERIFIER_H_

#include <string>

namespace crossdesk::ticket {

// 形如 eyJ...eyJ...<sig>（三段 base64url）
bool LooksLikeTicket(const std::string& credential);

// 校验签名与声明；machine 需与 transmission_id 一致。
bool Verify(const std::string& token, const std::string& machine,
            std::string* reason);

}  // namespace crossdesk::ticket

#endif  // CROSSDESK_TICKET_VERIFIER_H_
