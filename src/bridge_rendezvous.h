// Bridge rendezvous registry（bridge-ticket.md §3.4 #11/#12、§4.2、§12）。
//
// crossdesk-server 在 bridge 模式下是**先验**方：bridge host 用 C2 票注册一个
// rendezvous（transmission id），客户端随后用 C1 票 join 该 rendezvous。本模块
// 维护"一人一票一主"的注册表并做 C1 元组一致性校验（§3.4 #11/#12）：
//
//   * 同一个 rendezvous 只能被一个 bridge host 注册（BRIDGE_RENDEZVOUS_CONFLICT）；
//   * C2 的 jti 一次性（重放 → TICKET_REPLAY，进程内 TTL = exp）；
//   * C1 的 bridge_sid/bridge_host/sid/target_machine 必须逐项等于注册元组，
//     否则 BRIDGE_SESSION_MISMATCH。
//
// 注册记录与连接同寿：调用方在 host 连接断开/`unregister_bridge_transmission`
// 时调用 Unregister。注册表本身是进程内状态（服务端重启后 supervisor 重新
// 取 C2 注册，契约 §4.2 "重注册"），不落盘、不参与安全边界之外的授权。
//
// 本模块只依赖标准库，可脱离 websocket 服务独立单测。
#ifndef CROSSDESK_BRIDGE_RENDEZVOUS_H_
#define CROSSDESK_BRIDGE_RENDEZVOUS_H_

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace crossdesk::bridge {

// 冻结 ID 形状（bridge-ticket.md §1.2）。供 verifier/注册表共用。
bool IsRendezvousId(const std::string& value);  // `brg-` + 22 base64url
bool IsBridgeHostId(const std::string& value);  // `bh-` + 16 lowercase hex
bool IsBridgeSid(const std::string& value);     // `bs-` + UUIDv4 (lowercase)
bool IsWorkerId(const std::string& value);      // `w-` + 8 lowercase hex
bool IsTargetMachineId(const std::string& value);  // CrossDesk device id (digits)

// C2 注册载荷（bridge-ticket.md §4.1 声明的服务端视角）。
struct Registration {
  std::string rendezvous;      // `brg-` + 22 base64url（= transmission id）
  std::string bridge_host;     // `bh-` + 16 hex（= C2.sub 去掉 `bridge:`）
  std::string bridge_sid;      // `bs-` + UUIDv4
  std::string sid;             // 桌面会话 id
  std::string target_machine;  // 容器 CrossDesk device id（数字串）
  std::string worker_id;       // `w-` + 8 hex
  std::string cnf_x;           // worker 会话公钥（base64url Ed25519，审计/排障）
  std::string c2_jti;          // 注册动作的 jti（一次性）
  int64_t expires_at = 0;      // C2.exp（只用于 jti 去重窗口）
};

enum class RegisterError {
  kNone = 0,
  kInvalidArgument,   // 格式/字段非法
  kRendezvousConflict,  // 该 rendezvous 已被别的 host 注册
  kReplay,            // C2 jti 已用过
};

// 稳定错误码字符串（契约 §11.1）。
const char* RegisterErrorCode(RegisterError error);

struct RegisterResult {
  RegisterError error = RegisterError::kNone;
  std::string reason;  // 服务端日志用细分原因（不返回客户端）
  // 注册记录的保留截止时间（Unix 秒）；成功时填 `register_bridge_transmission`
  // 响应的 expires_at（契约 §4.2）。记录与会话同寿，这是服务端防御上限。
  int64_t expires_at = 0;
  bool ok() const { return error == RegisterError::kNone; }
};

// C1 join 与注册元组的一致性（契约 §3.4 #11/#12）。
enum class JoinCheck {
  kOk = 0,
  kNotRegistered,      // 没有该 rendezvous 的注册（或已过期）
  kSessionMismatch,    // bridge_sid/sid 与注册不符
  kHostMismatch,       // C1.bridge_host 不是注册的 host
  kTargetMismatch,     // target_machine 与注册不符
};

// 稳定错误码字符串（契约 §11.1）；kOk 返回空串。
const char* JoinCheckCode(JoinCheck check);

class RendezvousRegistry {
 public:
  // 进程级单例（信令服务一个进程一个注册表）。
  static RendezvousRegistry& Instance();

  // 注册一个 rendezvous（C2 成功验签后调用）。同 host + 同 bridge_sid 的
  // 重注册（新 jti）覆盖旧记录；不同 host 注册同一 rendezvous → conflict。
  RegisterResult Register(const Registration& registration, int64_t now);

  // 注销（host 断开/会话销毁）。返回是否删除了一条记录。
  bool Unregister(const std::string& rendezvous, const std::string& bridge_host);

  // 查询注册记录（不发变更；用于日志/诊断）。
  bool Lookup(const std::string& rendezvous, Registration* out) const;

  // C1 join 前的元组一致性校验。`now` 用于清理过期记录。
  JoinCheck CheckJoin(const std::string& rendezvous,
                      const std::string& bridge_sid,
                      const std::string& bridge_host, const std::string& sid,
                      const std::string& target_machine, int64_t now) const;

  // 测试/运维：当前注册数量。
  size_t Size() const;

  // 清理过期记录（C2 jti 去重窗口 + 防御性注册保留上限），返回删除的记录数。
  // 调用方在周期性维护 tick（join delivery tick）里调用，用于注销/超时清理。
  size_t Sweep(int64_t now);

 private:
  RendezvousRegistry() = default;

  struct Entry {
    Registration registration;
    int64_t expires_at = 0;  // C2.exp + skew（注册记录的最长保留窗口）
  };

  void SweepLocked(int64_t now) const;

  mutable std::mutex mutex_;
  mutable std::unordered_map<std::string, Entry> entries_;
  // C2 jti 一次性窗口：jti → exp（Unix 秒）。
  mutable std::unordered_map<std::string, int64_t> used_c2_jti_;
  mutable size_t inserts_since_sweep_ = 0;
};

}  // namespace crossdesk::bridge

#endif  // CROSSDESK_BRIDGE_RENDEZVOUS_H_
