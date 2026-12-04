#include "bridge_rendezvous.h"

#include <utility>

namespace crossdesk::bridge {

namespace {

// C2 注册记录的最长保留窗口：契约 §4.2 注册记录与会话同寿，C2 票本身的 exp
// 只授权"注册动作"，registry 用它上限 + 时钟偏差清理陈旧记录。
constexpr int64_t kClockSkewSeconds = 60;
// 防御上限，避免异常 exp 让注册记录长期驻留。
constexpr int64_t kMaxRegistrationLifetimeSeconds = 86400;
constexpr size_t kMaxRegistrations = 4096;
constexpr size_t kSweepInterval = 64;

bool HasPrefix(const std::string& value, const char* prefix) {
  const std::string p(prefix);
  return value.size() >= p.size() && value.compare(0, p.size(), p) == 0;
}

bool IsLowerHex(const std::string& value) {
  if (value.empty()) return false;
  for (const char c : value) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

bool IsBase64UrlChar(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_';
}

bool IsLowerUuid(const std::string& value) {
  if (value.size() != 36) return false;
  for (size_t i = 0; i < value.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (value[i] != '-') return false;
    } else if (!((value[i] >= '0' && value[i] <= '9') ||
                 (value[i] >= 'a' && value[i] <= 'f'))) {
      return false;
    }
  }
  // UUIDv4：版本位 4，variant 位 8/9/a/b（契约 §1.2 bridge_sid 是 UUIDv4）。
  return value[14] == '4' && (value[19] == '8' || value[19] == '9' ||
                              value[19] == 'a' || value[19] == 'b');
}

}  // namespace

bool IsRendezvousId(const std::string& value) {
  if (value.size() != 26 || !HasPrefix(value, "brg-")) return false;
  for (size_t i = 4; i < value.size(); ++i) {
    if (!IsBase64UrlChar(value[i])) return false;
  }
  return true;
}

bool IsBridgeHostId(const std::string& value) {
  return value.size() == 19 && HasPrefix(value, "bh-") &&
         IsLowerHex(value.substr(3));
}

bool IsBridgeSid(const std::string& value) {
  return value.size() == 39 && HasPrefix(value, "bs-") &&
         IsLowerUuid(value.substr(3));
}

bool IsWorkerId(const std::string& value) {
  return value.size() == 10 && HasPrefix(value, "w-") &&
         IsLowerHex(value.substr(2));
}

bool IsTargetMachineId(const std::string& value) {
  if (value.empty() || value.size() > 32) return false;
  for (const char c : value) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

const char* RegisterErrorCode(RegisterError error) {
  switch (error) {
    case RegisterError::kNone:
      return "";
    case RegisterError::kInvalidArgument:
      return "INVALID_ARGUMENT";
    case RegisterError::kRendezvousConflict:
      return "BRIDGE_RENDEZVOUS_CONFLICT";
    case RegisterError::kReplay:
      return "TICKET_REPLAY";
  }
  return "INVALID_ARGUMENT";
}

const char* JoinCheckCode(JoinCheck check) {
  switch (check) {
    case JoinCheck::kOk:
      return "";
    case JoinCheck::kNotRegistered:
      return "BRIDGE_SESSION_MISMATCH";
    case JoinCheck::kSessionMismatch:
      return "BRIDGE_SESSION_MISMATCH";
    case JoinCheck::kHostMismatch:
      return "BRIDGE_HOST_MISMATCH";
    case JoinCheck::kTargetMismatch:
      return "BRIDGE_TARGET_MISMATCH";
  }
  return "BRIDGE_SESSION_MISMATCH";
}

RendezvousRegistry& RendezvousRegistry::Instance() {
  static RendezvousRegistry registry;
  return registry;
}

void RendezvousRegistry::SweepLocked(int64_t now) const {
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (it->second.expires_at <= now) {
      it = entries_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = used_c2_jti_.begin(); it != used_c2_jti_.end();) {
    if (it->second <= now) {
      it = used_c2_jti_.erase(it);
    } else {
      ++it;
    }
  }
}

RegisterResult RendezvousRegistry::Register(const Registration& registration,
                                            int64_t now) {
  RegisterResult result;
  const auto fail = [&result](RegisterError error, const char* reason) {
    result.error = error;
    result.reason = reason;
    return result;
  };

  if (!IsRendezvousId(registration.rendezvous))
    return fail(RegisterError::kInvalidArgument, "invalid rendezvous id");
  if (!IsBridgeHostId(registration.bridge_host))
    return fail(RegisterError::kInvalidArgument, "invalid bridge_host");
  if (!IsBridgeSid(registration.bridge_sid))
    return fail(RegisterError::kInvalidArgument, "invalid bridge_sid");
  if (registration.sid.empty() || registration.sid.size() > 64)
    return fail(RegisterError::kInvalidArgument, "invalid sid");
  if (!IsTargetMachineId(registration.target_machine))
    return fail(RegisterError::kInvalidArgument, "invalid target_machine");
  if (!IsWorkerId(registration.worker_id))
    return fail(RegisterError::kInvalidArgument, "invalid worker_id");
  if (registration.c2_jti.empty() || registration.c2_jti.size() > 256)
    return fail(RegisterError::kInvalidArgument, "invalid c2 jti");
  if (registration.expires_at <= now - kClockSkewSeconds)
    return fail(RegisterError::kInvalidArgument, "c2 token expired");
  if (registration.expires_at > now + kMaxRegistrationLifetimeSeconds)
    return fail(RegisterError::kInvalidArgument, "c2 lifetime too long");

  std::lock_guard<std::mutex> lock(mutex_);
  if (inserts_since_sweep_ >= kSweepInterval ||
      entries_.size() > kMaxRegistrations) {
    SweepLocked(now);
    inserts_since_sweep_ = 0;
  }
  ++inserts_since_sweep_;
  if (used_c2_jti_.find(registration.c2_jti) != used_c2_jti_.end())
    return fail(RegisterError::kReplay, "c2 jti already used");

  const auto existing = entries_.find(registration.rendezvous);
  if (existing != entries_.end() &&
      existing->second.registration.bridge_host != registration.bridge_host) {
    // 一人一主：别的 host 已注册该 rendezvous。
    return fail(RegisterError::kRendezvousConflict,
                "rendezvous already registered by another bridge host");
  }
  // 注册记录与会话同寿（契约 §4.2）：C2 的 exp 只授权"注册动作"，不能把注册
  // 记录限死在 60 s（C1 的 TTL 是 300 s）。记录由 Unregister（host 断开/会话
  // 销毁）清理；这里只保留一个防御性上限，避免调用方漏清理导致无界驻留。
  Entry entry;
  entry.registration = registration;
  entry.expires_at = now + kMaxRegistrationLifetimeSeconds;
  const int64_t c2_jti_expires_at = registration.expires_at + kClockSkewSeconds;
  entries_[registration.rendezvous] = std::move(entry);
  used_c2_jti_[registration.c2_jti] = c2_jti_expires_at;
  result.error = RegisterError::kNone;
  result.expires_at = now + kMaxRegistrationLifetimeSeconds;
  return result;
}

bool RendezvousRegistry::Unregister(const std::string& rendezvous,
                                    const std::string& bridge_host) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = entries_.find(rendezvous);
  if (it == entries_.end()) return false;
  // 只允许注册者撤销自己的记录（避免伪造 unregister 抢会话）。
  if (it->second.registration.bridge_host != bridge_host) return false;
  entries_.erase(it);
  return true;
}

bool RendezvousRegistry::Lookup(const std::string& rendezvous,
                                Registration* out) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = entries_.find(rendezvous);
  if (it == entries_.end()) return false;
  if (out) *out = it->second.registration;
  return true;
}

JoinCheck RendezvousRegistry::CheckJoin(
    const std::string& rendezvous, const std::string& bridge_sid,
    const std::string& bridge_host, const std::string& sid,
    const std::string& target_machine, int64_t now) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = entries_.find(rendezvous);
  if (it == entries_.end()) return JoinCheck::kNotRegistered;
  if (it->second.expires_at <= now) return JoinCheck::kNotRegistered;
  const Registration& registration = it->second.registration;
  if (registration.bridge_host != bridge_host) return JoinCheck::kHostMismatch;
  if (registration.bridge_sid != bridge_sid || registration.sid != sid)
    return JoinCheck::kSessionMismatch;
  if (registration.target_machine != target_machine)
    return JoinCheck::kTargetMismatch;
  return JoinCheck::kOk;
}

size_t RendezvousRegistry::Size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return entries_.size();
}

size_t RendezvousRegistry::Sweep(int64_t now) {
  std::lock_guard<std::mutex> lock(mutex_);
  const size_t before = entries_.size() + used_c2_jti_.size();
  SweepLocked(now);
  inserts_since_sweep_ = 0;
  return before - (entries_.size() + used_c2_jti_.size());
}

}  // namespace crossdesk::bridge
