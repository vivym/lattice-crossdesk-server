#include "ticket_verifier.h"

#include "bridge_rendezvous.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <chrono>
#include <cstdlib>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include <nlohmann/json.hpp>

namespace crossdesk::ticket {

namespace {

using json = nlohmann::json;

constexpr int64_t kClockSkewSeconds = 60;
// ticket.md §3：ticket 字段 JSON 层上限 8 KB；cnf_sig 是 64 字节签名，
// base64url 后 86 字符，留足余量即可。
constexpr size_t kMaxTokenBytes = 8192;
constexpr size_t kMaxSegmentBytes = 8192;
constexpr size_t kMaxCnfSigBytes = 256;
constexpr size_t kMaxJtiBytes = 256;
constexpr size_t kMaxClaimBytes = 256;
constexpr size_t kMaxMachineBytes = 128;
constexpr size_t kMaxJwkFieldBytes = 128;
constexpr size_t kEd25519PublicKeyBytes = 32;
constexpr size_t kEd25519SignatureBytes = 64;
// 契约 TTL 是 300s；这里只做上限防御（拒绝明显超出策略的票据），
// 避免异常 exp 让去重缓存长期驻留。
constexpr int64_t kMaxTicketLifetimeSeconds = 86400;

// 进程内 jti 去重缓存的上限。正常流量远达不到：只有验签通过的票据才会
// 写入，攻击者无法用垃圾数据填充。
constexpr size_t kMaxReplayEntries = 200000;
constexpr size_t kReplaySweepInterval = 256;

int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string Env(const char* name, const char* fallback = "") {
  const char* value = std::getenv(name);
  return value && *value ? value : fallback;
}

int DecodeBase64UrlChar(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  // 容忍标准 base64 的 +/（JWT 规范只允许 -_），反正是等价编码。
  if (c == '-' || c == '+') return 62;
  if (c == '_' || c == '/') return 63;
  return -1;
}

// base64url（RFC 4648 §5）解码，允许末尾 padding 但非必需。
// 拒绝空串、超长、非法字符和非法长度；解码结果写入 out。
bool DecodeBase64Url(const std::string& in, size_t max_encoded,
                     std::string* out) {
  if (in.empty() || in.size() > max_encoded) return false;
  std::string body = in;
  size_t padding = 0;
  while (!body.empty() && body.back() == '=') {
    body.pop_back();
    ++padding;
  }
  if (padding > 2) return false;
  if (body.empty() || body.size() % 4 == 1) return false;
  if (padding > 0 && (body.size() + padding) % 4 != 0) return false;

  out->clear();
  out->reserve(body.size() * 3 / 4);
  uint32_t accumulator = 0;
  int bits = 0;
  for (const char c : body) {
    const int value = DecodeBase64UrlChar(c);
    if (value < 0) return false;
    accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<char>((accumulator >> bits) & 0xFF));
    }
  }
  // 末尾未用到的位必须为 0（非规范编码直接拒绝）。
  if (bits > 0 && (accumulator & ((1u << bits) - 1u)) != 0) return false;
  return true;
}

// 进程内公钥缓存：按路径缓存，进程生命周期内只读，避免每次 join 读盘。
// 用 shared_ptr 保证并发调用时不会因路径切换释放正在使用的 key。
std::shared_ptr<EVP_PKEY> LoadTicketPublicKey(std::string* reason) {
  static std::mutex mutex;
  static std::map<std::string, std::shared_ptr<EVP_PKEY>> cache;

  const std::string path = Env("CROSSDESK_TICKET_PUBKEY_FILE");
  if (path.empty()) {
    if (reason) *reason = "CROSSDESK_TICKET_PUBKEY_FILE not set";
    return nullptr;
  }
  {
    std::lock_guard<std::mutex> lock(mutex);
    const auto it = cache.find(path);
    if (it != cache.end()) return it->second;
  }

  BIO* bio = BIO_new_file(path.c_str(), "r");
  if (!bio) {
    if (reason) *reason = "cannot open public key: " + path;
    return nullptr;
  }
  EVP_PKEY* loaded = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!loaded) {
    if (reason) *reason = "invalid public key: " + path;
    return nullptr;
  }
  std::shared_ptr<EVP_PKEY> key(loaded, EVP_PKEY_free);
  if (EVP_PKEY_get_base_id(key.get()) != EVP_PKEY_RSA) {
    if (reason) *reason = "ticket public key is not RSA: " + path;
    return nullptr;
  }

  std::lock_guard<std::mutex> lock(mutex);
  const auto it = cache.find(path);
  if (it != cache.end()) return it->second;  // 另一个线程先加载完成
  cache.emplace(path, key);
  return key;
}

bool SplitJwt(const std::string& token, std::string* header,
              std::string* payload, std::string* signature) {
  const auto first = token.find('.');
  if (first == std::string::npos) return false;
  const auto second = token.find('.', first + 1);
  if (second == std::string::npos) return false;
  if (token.find('.', second + 1) != std::string::npos) return false;
  *header = token.substr(0, first);
  *payload = token.substr(first + 1, second - first - 1);
  *signature = token.substr(second + 1);
  return !header->empty() && !payload->empty() && !signature->empty();
}

bool ClaimString(const json& claims, const char* key, size_t max_length,
                 std::string* out) {
  if (!claims.is_object()) return false;
  const auto it = claims.find(key);
  if (it == claims.end() || !it->is_string()) return false;
  const std::string& value = it->get_ref<const std::string&>();
  if (value.empty() || value.size() > max_length) return false;
  *out = value;
  return true;
}

bool ClaimInteger(const json& claims, const char* key, int64_t* out) {
  if (!claims.is_object()) return false;
  const auto it = claims.find(key);
  if (it == claims.end()) return false;
  if (it->is_number_integer()) {
    *out = it->get<int64_t>();
    return true;
  }
  if (it->is_number_unsigned()) {
    const uint64_t value = it->get<uint64_t>();
    if (value > static_cast<uint64_t>(INT64_MAX)) return false;
    *out = static_cast<int64_t>(value);
    return true;
  }
  return false;
}

// RS256 = RSASSA-PKCS1-v1_5 + SHA-256。
bool VerifyRs256(EVP_PKEY* key, const std::string& signing_input,
                 const std::string& signature) {
  if (!key || signature.empty()) return false;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = false;
  if (ctx &&
      EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) == 1) {
    ok = EVP_DigestVerify(
             ctx, reinterpret_cast<const unsigned char*>(signature.data()),
             signature.size(),
             reinterpret_cast<const unsigned char*>(signing_input.data()),
             signing_input.size()) == 1;
  }
  EVP_MD_CTX_free(ctx);
  return ok;
}

// Ed25519 是纯签名算法：DigestVerify 一次性传入完整报文，md 必须为 NULL。
bool VerifyEd25519(const std::string& public_key, const std::string& signature,
                   const std::string& message) {
  if (public_key.size() != kEd25519PublicKeyBytes ||
      signature.size() != kEd25519SignatureBytes)
    return false;
  std::shared_ptr<EVP_PKEY> key(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr,
          reinterpret_cast<const unsigned char*>(public_key.data()),
          public_key.size()),
      EVP_PKEY_free);
  if (!key) return false;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = false;
  if (ctx && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key.get()) ==
                 1) {
    ok = EVP_DigestVerify(
             ctx, reinterpret_cast<const unsigned char*>(signature.data()),
             signature.size(),
             reinterpret_cast<const unsigned char*>(message.data()),
             message.size()) == 1;
  }
  EVP_MD_CTX_free(ctx);
  return ok;
}

// jti 去重：进程内 LRU 风格 TTL 缓存（ticket.md §7）。
// 只在票据完整验签通过后写入，因此缓存里不会有攻击者可控的垃圾数据。
class JtiReplayCache {
 public:
  static JtiReplayCache& Instance() {
    static JtiReplayCache cache;
    return cache;
  }

  // 返回 false 表示同一 jti 在有效期内重复出现。
  bool Insert(const std::string& jti, int64_t expires_at,
              std::string* reason) {
    const int64_t now = NowSeconds();
    std::lock_guard<std::mutex> lock(mutex_);
    if (inserts_since_sweep_ >= kReplaySweepInterval ||
        entries_.size() > kMaxReplayEntries) {
      SweepLocked(now);
      inserts_since_sweep_ = 0;
    }
    if (entries_.size() >= kMaxReplayEntries) {
      // 去重不是安全边界：缓存打满时重置，只损失重复提交检测精度，
      // 不会让没有私钥的攻击者获得访问权。
      entries_.clear();
    }
    ++inserts_since_sweep_;
    const auto inserted = entries_.emplace(jti, expires_at);
    if (!inserted.second && inserted.first->second > now) {
      if (reason) *reason = "ticket replay";
      return false;
    }
    // 过期条目允许复用同一个 jti（票据本身也已过期，exp 检查会先拒绝）。
    inserted.first->second = expires_at;
    return true;
  }

 private:
  JtiReplayCache() = default;

  void SweepLocked(int64_t now) {
    for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->second <= now)
        it = entries_.erase(it);
      else
        ++it;
    }
  }

  std::mutex mutex_;
  std::unordered_map<std::string, int64_t> entries_;
  size_t inserts_since_sweep_ = 0;
};

}  // namespace

const char* ErrorCode(Error error) {
  switch (error) {
    case Error::kNone:
      return "";
    case Error::kTicketRequired:
      return "TICKET_REQUIRED";
    case Error::kTicketInvalid:
      return "TICKET_INVALID";
    case Error::kCnfMissing:
      return "CNF_MISSING";
    case Error::kCnfStale:
      return "CNF_STALE";
    case Error::kCnfBadSig:
      return "CNF_BAD_SIG";
    case Error::kTicketReplay:
      return "TICKET_REPLAY";
  }
  return "TICKET_INVALID";
}

bool LooksLikeTicket(const std::string& credential) {
  return credential.rfind("eyJ", 0) == 0 &&
         credential.find('.') != std::string::npos;
}

std::string PopCanonicalV1(const std::string& jti, const std::string& machine,
                           int64_t cnf_ts) {
  return "lattice-pop-v1\n" + jti + "\n" + machine + "\n" +
         std::to_string(cnf_ts);
}

std::string PopCanonicalV2(const std::string& jti, const std::string& machine,
                           const std::string& bridge_sid,
                           const std::string& target_machine, int64_t cnf_ts) {
  return "lattice-pop-bridge-v1\n" + jti + "\n" + machine + "\n" + bridge_sid +
         "\n" + target_machine + "\n" + std::to_string(cnf_ts);
}

Result Verify(const std::string& token, const std::string& machine,
              const PopProof& proof) {
  Result result;
  const auto fail = [&result](Error error, std::string reason) {
    result.error = error;
    result.reason = std::move(reason);
    return result;
  };

  // 契约 §5 第 1、2 步：字段存在与 RS256 验签。
  if (token.empty()) return fail(Error::kTicketRequired, "missing ticket");
  if (token.size() > kMaxTokenBytes)
    return fail(Error::kTicketInvalid, "ticket exceeds 8 KB");
  // C2 注册报文没有 join 的 transmission_id，允许空 machine（由票据声明提供）；
  // 其它路径在解析出 aud 后仍要求非空（见下方）。
  if (machine.size() > kMaxMachineBytes ||
      machine.find('\0') != std::string::npos)
    return fail(Error::kTicketInvalid, "invalid transmission id");

  std::string header_b64, payload_b64, signature_b64;
  if (!SplitJwt(token, &header_b64, &payload_b64, &signature_b64))
    return fail(Error::kTicketInvalid, "malformed ticket");
  std::string header_raw;
  if (!DecodeBase64Url(header_b64, kMaxSegmentBytes, &header_raw))
    return fail(Error::kTicketInvalid, "bad header encoding");
  json header;
  try {
    header = json::parse(header_raw);
  } catch (const json::exception&) {
    return fail(Error::kTicketInvalid, "bad header json");
  }
  if (!header.is_object() || header.value("alg", "") != "RS256")
    return fail(Error::kTicketInvalid, "unsupported alg");

  // 单公钥部署：kid 若配置了期望值必须匹配。契约 §2 的多 kid 缓存/刷新
  // 需要控制面 JWKS 支持，M0 只校验本地公钥文件。
  const std::string expected_kid = Env("CROSSDESK_TICKET_KID");
  if (!expected_kid.empty()) {
    const auto kid = header.find("kid");
    if (kid == header.end() || !kid->is_string() ||
        kid->get_ref<const std::string&>() != expected_kid)
      return fail(Error::kTicketInvalid, "unknown kid");
  }

  std::string signature;
  if (!DecodeBase64Url(signature_b64, kMaxSegmentBytes, &signature))
    return fail(Error::kTicketInvalid, "bad signature encoding");
  std::string key_reason;
  const auto key = LoadTicketPublicKey(&key_reason);
  if (!key) return fail(Error::kTicketInvalid, "ticket key unavailable: " + key_reason);
  // 签名输入是 "header.payload" 原文。
  const std::string signing_input = token.substr(0, token.rfind('.'));
  if (!VerifyRs256(key.get(), signing_input, signature))
    return fail(Error::kTicketInvalid, "bad ticket signature");

  std::string payload_raw;
  if (!DecodeBase64Url(payload_b64, kMaxSegmentBytes, &payload_raw))
    return fail(Error::kTicketInvalid, "bad payload encoding");
  json claims;
  try {
    claims = json::parse(payload_raw);
  } catch (const json::exception&) {
    return fail(Error::kTicketInvalid, "bad payload json");
  }

  // 契约 §5 第 3 步 + bridge-ticket §3.4 #3：aud 选择校验路径。
  const std::string expected_aud = Env("CROSSDESK_TICKET_AUD", "crossdesk-host");
  const std::string bridge_aud =
      Env("CROSSDESK_BRIDGE_TICKET_AUD", "crossdesk-bridge");
  const std::string bridge_host_aud =
      Env("CROSSDESK_BRIDGE_HOST_TICKET_AUD", "crossdesk-bridge-host");
  std::string aud;
  if (!ClaimString(claims, "aud", kMaxClaimBytes, &aud))
    return fail(Error::kTicketInvalid, "missing aud claim");
  if (aud == expected_aud) {
    result.mode = Mode::kDirect;
  } else if (!bridge_aud.empty() && aud == bridge_aud) {
    result.mode = Mode::kBridge;
  } else if (!bridge_host_aud.empty() && aud == bridge_host_aud) {
    result.mode = Mode::kBridgeHost;
  } else {
    return fail(Error::kTicketInvalid, "unexpected aud");
  }
  const std::string expected_iss = Env("CROSSDESK_TICKET_ISSUER");
  if (!expected_iss.empty()) {
    std::string iss;
    if (!ClaimString(claims, "iss", kMaxClaimBytes, &iss) || iss != expected_iss)
      return fail(Error::kTicketInvalid, "unexpected iss");
  }
  if (!ClaimString(claims, "machine", kMaxMachineBytes, &result.machine))
    return fail(Error::kTicketInvalid, "missing machine claim");
  // 契约 §5 第 4 步：machine == join 的 transmission id（C2 无 join，见下）。
  if (result.mode == Mode::kBridgeHost) {
    // bridge-ticket §4.2 #5：C2 的 machine 必须是合法 rendezvous id；调用方若
    // 指定了期望 rendezvous（可选字段），必须逐字节一致。
    if (!crossdesk::bridge::IsRendezvousId(result.machine))
      return fail(Error::kTicketInvalid,
                  "bridge host ticket machine is not a rendezvous id");
    if (!machine.empty() && result.machine != machine)
      return fail(Error::kTicketInvalid, "machine mismatch");
  } else {
    if (machine.empty())
      return fail(Error::kTicketInvalid, "invalid transmission id");
    if (result.machine != machine)
      return fail(Error::kTicketInvalid, "machine mismatch");
  }
  // bridge-ticket §3.1：C1 的 machine 必须是 rendezvous（`brg-`），防止直连票
  // 混入 bridge 路径。
  if (result.mode == Mode::kBridge &&
      !crossdesk::bridge::IsRendezvousId(result.machine))
    return fail(Error::kTicketInvalid, "bridge ticket machine is not a rendezvous id");
  if (!ClaimString(claims, "jti", kMaxJtiBytes, &result.jti))
    return fail(Error::kTicketInvalid, "missing jti claim");
  // sid/sub 只用于日志与审计，缺失不拒绝（契约要求的校验项里没有它们）。
  ClaimString(claims, "sid", kMaxClaimBytes, &result.sid);
  ClaimString(claims, "sub", kMaxClaimBytes, &result.user_id);

  // 契约 §5 第 5 步：nbf/exp ±60s。
  const int64_t now = NowSeconds();
  int64_t exp = 0;
  if (!ClaimInteger(claims, "exp", &exp))
    return fail(Error::kTicketInvalid, "missing exp claim");
  if (exp < now - kClockSkewSeconds) return fail(Error::kTicketInvalid, "ticket expired");
  if (exp > now + kMaxTicketLifetimeSeconds)
    return fail(Error::kTicketInvalid, "ticket lifetime too long");
  int64_t nbf = 0;
  if (ClaimInteger(claims, "nbf", &nbf) && nbf > now + kClockSkewSeconds)
    return fail(Error::kTicketInvalid, "ticket not yet valid");
  result.exp = exp;

  // 契约 §5 第 6 步：cnf 是合法 Ed25519 OKP JWK。
  const auto cnf = claims.find("cnf");
  if (cnf == claims.end() || !cnf->is_object())
    return fail(Error::kCnfMissing, "missing cnf");
  std::string kty, crv, x;
  if (!ClaimString(*cnf, "kty", kMaxJwkFieldBytes, &kty) || kty != "OKP")
    return fail(Error::kCnfMissing, "cnf kty is not OKP");
  if (!ClaimString(*cnf, "crv", kMaxJwkFieldBytes, &crv) || crv != "Ed25519")
    return fail(Error::kCnfMissing, "cnf crv is not Ed25519");
  if (!ClaimString(*cnf, "x", kMaxJwkFieldBytes, &x))
    return fail(Error::kCnfMissing, "missing cnf x");
  std::string client_public_key;
  if (!DecodeBase64Url(x, kMaxJwkFieldBytes, &client_public_key) ||
      client_public_key.size() != kEd25519PublicKeyBytes)
    return fail(Error::kCnfMissing, "cnf x is not a 32-byte Ed25519 key");
  result.cnf_x = x;

  // bridge-ticket §3.1/§3.4 #11：bridge 声明是冻结 schema，缺失/形状错误
  // 一律 TICKET_INVALID（消费方不猜测）。
  if (result.mode == Mode::kBridge) {
    if (!ClaimString(claims, "bridge_sid", kMaxClaimBytes, &result.bridge_sid) ||
        !crossdesk::bridge::IsBridgeSid(result.bridge_sid))
      return fail(Error::kTicketInvalid, "missing/invalid bridge_sid");
    if (!ClaimString(claims, "bridge_host", kMaxClaimBytes, &result.bridge_host) ||
        !crossdesk::bridge::IsBridgeHostId(result.bridge_host))
      return fail(Error::kTicketInvalid, "missing/invalid bridge_host");
    if (!ClaimString(claims, "worker_id", kMaxClaimBytes, &result.worker_id) ||
        !crossdesk::bridge::IsWorkerId(result.worker_id))
      return fail(Error::kTicketInvalid, "missing/invalid worker_id");
    if (!ClaimString(claims, "target_machine", kMaxClaimBytes,
                     &result.target_machine) ||
        !crossdesk::bridge::IsTargetMachineId(result.target_machine))
      return fail(Error::kTicketInvalid, "missing/invalid target_machine");
    // C1 的 sub 是用户（永不是 `bridge:` 特权主体，§3.1）。
    if (!result.user_id.empty() &&
        result.user_id.rfind("bridge:", 0) == 0)
      return fail(Error::kTicketInvalid, "bridge ticket has a bridge subject");
    // transport 是辅助声明（非安全判据），只校验形状。
    if (const auto transport = claims.find("transport");
        transport != claims.end()) {
      if (!transport->is_string() ||
          transport->get_ref<const std::string&>().size() > kMaxClaimBytes)
        return fail(Error::kTicketInvalid, "invalid transport claim");
      result.transport = transport->get_ref<const std::string&>();
    }
    // perms：至少含 view；只接受冻结的 view/input（未知权限 fail closed）。
    const auto perms = claims.find("perms");
    if (perms == claims.end() || !perms->is_array() || perms->empty() ||
        perms->size() > 8)
      return fail(Error::kTicketInvalid, "missing/invalid perms claim");
    bool has_view = false;
    for (const auto& perm : *perms) {
      if (!perm.is_string()) return fail(Error::kTicketInvalid, "invalid perm");
      const std::string& value = perm.get_ref<const std::string&>();
      if (value == "view") {
        has_view = true;
      } else if (value != "input") {
        return fail(Error::kTicketInvalid, "unknown perm");
      }
      result.perms.push_back(value);
    }
    if (!has_view)
      return fail(Error::kTicketInvalid, "perms must contain \"view\"");
  }

  // bridge-ticket §5.1：hop A 的 C3 是 aud=crossdesk-host 的容器 join 票，用
  // `sub=bridge:<bridge_host>` 标识 bridge 特权主体；bridge_sid/bridge_host/
  // worker_id 是控制面签名的冻结附加声明，容器本身忽略，但信令端转发 C4
  // admission 行时必须用它们与 join 行比对（防止客户端伪造绑定字段）。旧直连
  // 票的 sub 是用户 id，不进入该分支，行为逐字节不变。
  if (result.mode == Mode::kDirect &&
      result.user_id.rfind("bridge:", 0) == 0) {
    if (!ClaimString(claims, "bridge_sid", kMaxClaimBytes, &result.bridge_sid) ||
        !crossdesk::bridge::IsBridgeSid(result.bridge_sid))
      return fail(Error::kTicketInvalid, "missing/invalid C3 bridge_sid");
    if (!ClaimString(claims, "bridge_host", kMaxClaimBytes, &result.bridge_host) ||
        !crossdesk::bridge::IsBridgeHostId(result.bridge_host))
      return fail(Error::kTicketInvalid, "missing/invalid C3 bridge_host");
    if (!ClaimString(claims, "worker_id", kMaxClaimBytes, &result.worker_id) ||
        !crossdesk::bridge::IsWorkerId(result.worker_id))
      return fail(Error::kTicketInvalid, "missing/invalid C3 worker_id");
    // §5.1/§7 D7：sub 必须等于 bridge:<bridge_host>（bridge_id == bridge_host_id）。
    if (result.user_id != "bridge:" + result.bridge_host)
      return fail(Error::kTicketInvalid,
                  "C3 subject does not match bridge_host");
    if (!crossdesk::bridge::IsTargetMachineId(result.machine))
      return fail(Error::kTicketInvalid,
                  "C3 machine is not a container device id");
    // C3 的 machine 就是 target_machine（§5.1）；转发 C4 行时作为绑定字段。
    result.target_machine = result.machine;
  }

  // bridge-ticket §4.1/§4.2：C2 注册票的冻结声明。与 C1 共用 bridge_* 形状，
  // 额外要求 sub=bridge:<bridge_host>（控制面特权主体，客户端永远拿不到）。
  if (result.mode == Mode::kBridgeHost) {
    if (!ClaimString(claims, "bridge_sid", kMaxClaimBytes, &result.bridge_sid) ||
        !crossdesk::bridge::IsBridgeSid(result.bridge_sid))
      return fail(Error::kTicketInvalid, "missing/invalid bridge_sid");
    if (!ClaimString(claims, "bridge_host", kMaxClaimBytes, &result.bridge_host) ||
        !crossdesk::bridge::IsBridgeHostId(result.bridge_host))
      return fail(Error::kTicketInvalid, "missing/invalid bridge_host");
    if (!ClaimString(claims, "worker_id", kMaxClaimBytes, &result.worker_id) ||
        !crossdesk::bridge::IsWorkerId(result.worker_id))
      return fail(Error::kTicketInvalid, "missing/invalid worker_id");
    if (!ClaimString(claims, "target_machine", kMaxClaimBytes,
                     &result.target_machine) ||
        !crossdesk::bridge::IsTargetMachineId(result.target_machine))
      return fail(Error::kTicketInvalid, "missing/invalid target_machine");
    if (result.sid.empty() || result.sid.size() > 64)
      return fail(Error::kTicketInvalid, "missing/invalid sid");
    // §4.2 #4：sub 必须以 bridge: 开头，且去掉前缀等于 bridge_host 声明。
    const std::string expected_subject = "bridge:" + result.bridge_host;
    if (result.user_id != expected_subject)
      return fail(Error::kTicketInvalid,
                  "bridge host subject does not match bridge_host");
  }

  // 契约 §5 第 7、8 步：cnf_ts 时间窗 + 用 cnf.x 验 cnf_sig。
  if (proof.cnf_sig.empty()) return fail(Error::kCnfMissing, "missing cnf_sig");
  if (proof.cnf_ts <= 0) return fail(Error::kCnfMissing, "missing cnf_ts");
  if (proof.cnf_ts < now - kClockSkewSeconds ||
      proof.cnf_ts > now + kClockSkewSeconds)
    return fail(Error::kCnfStale, "cnf_ts outside -60s..+60s window");
  std::string client_signature;
  if (!DecodeBase64Url(proof.cnf_sig, kMaxCnfSigBytes, &client_signature) ||
      client_signature.size() != kEd25519SignatureBytes)
    return fail(Error::kCnfBadSig, "malformed cnf_sig");
  // §10.1：按 aud 选择 canonical（bridge C1/C2 用 v2；直连/C3 用 v1）。
  const std::string canonical =
      result.mode != Mode::kDirect
          ? PopCanonicalV2(result.jti, result.machine, result.bridge_sid,
                           result.target_machine, proof.cnf_ts)
          : PopCanonicalV1(result.jti, result.machine, proof.cnf_ts);
  if (!VerifyEd25519(client_public_key, client_signature, canonical))
    return fail(Error::kCnfBadSig, "cnf_sig verification failed");

  // 契约 §5 第 9 步：jti 去重（TTL = exp）。
  if (!JtiReplayCache::Instance().Insert(result.jti, exp, &result.reason)) {
    result.error = Error::kTicketReplay;
    return result;
  }
  result.error = Error::kNone;
  result.reason.clear();
  return result;
}

}  // namespace crossdesk::ticket
