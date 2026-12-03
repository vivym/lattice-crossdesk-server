// 桌面票据（JWT）与 PoP（持有性证明）校验。
//
// 契约：contracts/ticket.md、docs/ticket-pop.md。
//   - 票据由控制面用 RS256 签发，信令端只持有公钥
//     （CROSSDESK_TICKET_PUBKEY_FILE），离线验签；
//   - 票据 cnf 声明客户端会话的 Ed25519 公钥（OKP JWK）；join 时客户端用
//     对应私钥对 "lattice-pop-v1\n<jti>\n<machine>\n<cnf_ts>" 签名，本模块验签，
//     因此只拿到票据（没有私钥）无法使用；
//   - jti 去重是进程内 TTL 缓存：只做重复提交去重，不是安全边界，重启丢失
//     不影响安全性（ticket.md §6）。
//
// 本模块只依赖 OpenSSL 与 nlohmann/json，不依赖服务端日志/数据库：
// 细分原因通过 Result::reason 返回，由调用方写结构化日志；客户端只拿
// ErrorCode() 的粗粒度错误码。
#ifndef CROSSDESK_TICKET_VERIFIER_H_
#define CROSSDESK_TICKET_VERIFIER_H_

#include <cstdint>
#include <string>

namespace crossdesk::ticket {

// 客户端可见的粗粒度错误码（ticket.md §5）。细分原因只进 Result::reason。
enum class Error {
  kNone = 0,
  kTicketRequired,  // 缺少 ticket 字段
  kTicketInvalid,   // 非 RS256 / kid / iss / aud / machine / 时间窗 / jti 不合法
  kCnfMissing,      // 无 cnf、PoP 证据缺失或 JWK 非法
  kCnfStale,        // cnf_ts 超出 now ± 60s
  kCnfBadSig,       // cnf_sig 编码非法或验签失败
  kTicketReplay,    // jti 已使用（进程内去重）
};

// 客户端错误码字符串；kNone 返回空串。
const char* ErrorCode(Error error);

// join 报文中的 PoP 证据（ticket.md §3 的独立字段）。
struct PopProof {
  std::string cnf_sig;  // base64url 无填充，Ed25519 64 字节签名
  int64_t cnf_ts = 0;   // 客户端 Unix 秒；0 表示未提供
};

struct Result {
  Error error = Error::kNone;
  std::string reason;                     // 服务端日志用的细分原因
  std::string jti, sid, user_id, machine;  // 票据声明（解析到即填充，供日志/审计）
  bool ok() const { return error == Error::kNone; }
};

// 校验票据与 PoP。machine 为 join 的 transmission_id。
// 通过时把 jti 写入进程内去重缓存（TTL = exp）。
Result Verify(const std::string& token, const std::string& machine,
              const PopProof& proof);

// 仅判断凭证形状是否像 JWT（用于日志/旧客户端识别），不做任何校验。
bool LooksLikeTicket(const std::string& credential);

}  // namespace crossdesk::ticket

#endif  // CROSSDESK_TICKET_VERIFIER_H_
