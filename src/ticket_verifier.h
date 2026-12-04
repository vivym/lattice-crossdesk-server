// 桌面票据（JWT）与 PoP（持有性证明）校验（含 bridge C1）。
//
// 契约：contracts/ticket.md、docs/ticket-pop.md；
// bridge 两跳票据：contracts/bridge-ticket.md §3（C1）、§10（PoP canonical）。
//   - 票据由控制面用 RS256 签发，信令端只持有公钥
//     （CROSSDESK_TICKET_PUBKEY_FILE），离线验签；
//   - 票据 cnf 声明客户端会话的 Ed25519 公钥（OKP JWK）；join 时客户端用
//     对应私钥对 canonical 签名，本模块验签，因此只拿到票据（没有私钥）无法使用；
//   - **PoP canonical 按 aud 选择**（bridge-ticket.md §10.1）：
//       aud=crossdesk-host        → "lattice-pop-v1"（v1，直连/C3，旧行为不变）
//       aud=crossdesk-bridge      → "lattice-pop-bridge-v1"（v2，C1：jti/machine/
//                                    bridge_sid/target_machine/cnf_ts，端到端绑定）
//       aud=crossdesk-bridge-host → 同一 v2 canonical（C2 注册票，§4.1/§10.1）
//     用错 canonical 必然验签失败（向量 v1-canonical-confusion）；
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
#include <vector>

namespace crossdesk::ticket {

// 票据路径：直连（aud=crossdesk-host）、bridge 客户端 join（aud=crossdesk-bridge）
// 或 bridge host 注册（aud=crossdesk-bridge-host）。
enum class Mode {
  kDirect = 0,
  kBridge = 1,
  kBridgeHost = 2,
};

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
  Mode mode = Mode::kDirect;              // 命中的校验路径
  // bridge 声明（仅 mode==kBridge/kBridgeHost 时填充；C1/C2 端到端绑定，
  // bridge-ticket.md §3.1/§4.1）
  std::string bridge_sid, bridge_host, worker_id, target_machine, transport;
  std::vector<std::string> perms;
  // C1 join 上下文转发（§3.4 末）与 C2 注册记录需要的声明。
  std::string cnf_x;   // base64url Ed25519 公钥（审计/注册元组）
  int64_t exp = 0;     // 票据 exp（Unix 秒，校验通过后填充）
  bool ok() const { return error == Error::kNone; }
  bool is_bridge() const { return mode == Mode::kBridge; }
  bool is_bridge_host() const { return mode == Mode::kBridgeHost; }
  // hop A 的 C3（bridge-ticket.md §5）：aud=crossdesk-host 的容器 join 票，用
  // `sub=bridge:<bridge_host>` 标识 bridge 特权主体并携带冻结的附加声明
  // （bridge_sid/bridge_host/worker_id）；成功时 target_machine = machine（容器
  // 设备 id）。旧直连票（sub=用户）不受影响，始终返回 false。
  bool is_container_join() const {
    return mode == Mode::kDirect && !bridge_sid.empty();
  }
};

// 校验票据与 PoP。machine 为 join 的 transmission_id（bridge 模式为
// rendezvous id）；C2 注册（aud=crossdesk-bridge-host）没有外部 join id，
// 传空串表示"使用票据声明里的 rendezvous"，非空时仍要求逐字节一致。
// aud 选择校验路径与 PoP canonical（§10.1）；通过时把 jti 写入进程内去重
// 缓存（TTL = exp）。
Result Verify(const std::string& token, const std::string& machine,
              const PopProof& proof);

// PoP canonical 字符串（导出给测试向量与 supervisor 复用；§3.6/§10.2）。
std::string PopCanonicalV1(const std::string& jti, const std::string& machine,
                           int64_t cnf_ts);
std::string PopCanonicalV2(const std::string& jti, const std::string& machine,
                           const std::string& bridge_sid,
                           const std::string& target_machine, int64_t cnf_ts);

// 仅判断凭证形状是否像 JWT（用于日志/旧客户端识别），不做任何校验。
bool LooksLikeTicket(const std::string& credential);

}  // namespace crossdesk::ticket

#endif  // CROSSDESK_TICKET_VERIFIER_H_
