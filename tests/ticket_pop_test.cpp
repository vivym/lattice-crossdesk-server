// 独立 PoP 校验测试：不依赖 xmake / spdlog / sqlite / websocketpp，只依赖
// g++（C++17）、OpenSSL 3.x 与 tests/thirdparty 下的 nlohmann/json。
//
//   make -C tests            # 编译并运行；等价于 build/ticket_pop_test
//
// 用测试进程内自生成的 RSA-2048 票据密钥与两把 Ed25519 会话密钥，按
// contracts/ticket.md §5 的校验顺序跑正/负用例：
//   - 正确签名 + 声明 → 通过；
//   - 篡改签名字节 / 换私钥 / 篡改 canonical 字段（jti/machine/cnf_ts）→ CNF_BAD_SIG；
//   - cnf_ts 过期或超前、票据过期/未生效、aud/machine 不符 → 对应错误码；
//   - 同一 jti 第二次 join → TICKET_REPLAY（同进程）；
//   - 失败的 PoP 不消耗 jti（客户端可换新签名重试）。
#include "bridge_rendezvous.h"
#include "ticket_verifier.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

namespace {

using nlohmann::json;
using Pkey = std::shared_ptr<EVP_PKEY>;

int g_checks = 0;
int g_failures = 0;

void Expect(bool condition, const std::string& message) {
  ++g_checks;
  if (condition) return;
  std::cerr << "FAIL: " << message << std::endl;
  ++g_failures;
}

void ExpectError(const crossdesk::ticket::Result& result,
                 crossdesk::ticket::Error expected, const std::string& message) {
  ++g_checks;
  if (result.error == expected) return;
  std::cerr << "FAIL: " << message << ": expected "
            << crossdesk::ticket::ErrorCode(expected) << ", got "
            << crossdesk::ticket::ErrorCode(result.error) << " ("
            << result.reason << ")" << std::endl;
  ++g_failures;
}

int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string NextJti() {
  static uint64_t counter = 0;
  return "jti-" + std::to_string(NowSeconds()) + "-" + std::to_string(++counter);
}

std::string B64UrlEncode(const std::string& raw) {
  std::string encoded(4 * ((raw.size() + 2) / 3) + 1, '\0');
  const int length = EVP_EncodeBlock(
      reinterpret_cast<unsigned char*>(encoded.data()),
      reinterpret_cast<const unsigned char*>(raw.data()),
      static_cast<int>(raw.size()));
  if (length < 0) return {};
  encoded.resize(static_cast<size_t>(length));
  for (char& c : encoded) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  while (!encoded.empty() && encoded.back() == '=') encoded.pop_back();
  return encoded;
}

Pkey MakeEd25519Key() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
  EVP_PKEY* key = nullptr;
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key) != 1)
    key = nullptr;
  EVP_PKEY_CTX_free(ctx);
  return Pkey(key, EVP_PKEY_free);
}

Pkey MakeRsaKey() { return Pkey(EVP_RSA_gen(2048), EVP_PKEY_free); }

std::string RawPublicKey(const Pkey& key) {
  size_t length = 0;
  if (!key ||
      EVP_PKEY_get_raw_public_key(key.get(), nullptr, &length) != 1)
    return {};
  std::string raw(length, '\0');
  if (EVP_PKEY_get_raw_public_key(
          key.get(), reinterpret_cast<unsigned char*>(raw.data()), &length) !=
      1)
    return {};
  raw.resize(length);
  return raw;
}

bool WritePublicKeyPem(const Pkey& key, const std::filesystem::path& path) {
  BIO* bio = BIO_new_file(path.string().c_str(), "w");
  if (!bio) return false;
  const bool ok = PEM_write_bio_PUBKEY(bio, key.get()) == 1;
  BIO_free(bio);
  return ok;
}

// Ed25519 签名（一次性传入完整报文）。
std::string SignEd25519(const Pkey& key, const std::string& message) {
  if (!key) return {};
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  std::string signature;
  size_t length = 0;
  bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key.get()) == 1 &&
            EVP_DigestSign(ctx, nullptr, &length,
                           reinterpret_cast<const unsigned char*>(message.data()),
                           message.size()) == 1;
  if (ok) {
    signature.resize(length);
    ok = EVP_DigestSign(
             ctx, reinterpret_cast<unsigned char*>(signature.data()), &length,
             reinterpret_cast<const unsigned char*>(message.data()),
             message.size()) == 1;
    if (ok) signature.resize(length);
  }
  EVP_MD_CTX_free(ctx);
  return signature;
}

std::string SignRsaSha256(const Pkey& key, const std::string& message) {
  if (!key) return {};
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  std::string signature;
  size_t length = 0;
  bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr,
                                      key.get()) == 1 &&
            EVP_DigestSign(ctx, nullptr, &length,
                           reinterpret_cast<const unsigned char*>(message.data()),
                           message.size()) == 1;
  if (ok) {
    signature.resize(length);
    ok = EVP_DigestSign(
             ctx, reinterpret_cast<unsigned char*>(signature.data()), &length,
             reinterpret_cast<const unsigned char*>(message.data()),
             message.size()) == 1;
    if (ok) signature.resize(length);
  }
  EVP_MD_CTX_free(ctx);
  return signature;
}

json Header() {
  return json{{"alg", "RS256"}, {"typ", "JWT"}, {"kid", "ticket-test-kid"}};
}

std::string MakeJwtWithHeader(const json& header, const json& claims,
                              const Pkey& signer) {
  const std::string header_b64 = B64UrlEncode(header.dump());
  const std::string payload_b64 = B64UrlEncode(claims.dump());
  const std::string signing_input = header_b64 + "." + payload_b64;
  return signing_input + "." + B64UrlEncode(SignRsaSha256(signer, signing_input));
}

std::string MakeJwt(const json& claims, const Pkey& signer) {
  return MakeJwtWithHeader(Header(), claims, signer);
}

json CnfJwk(const Pkey& key) {
  return json{{"kty", "OKP"}, {"crv", "Ed25519"},
              {"x", B64UrlEncode(RawPublicKey(key))}};
}

std::string Canonical(const std::string& jti, const std::string& machine,
                      int64_t cnf_ts) {
  return "lattice-pop-v1\n" + jti + "\n" + machine + "\n" +
         std::to_string(cnf_ts);
}

crossdesk::ticket::PopProof MakeProof(const Pkey& signer,
                                      const std::string& jti,
                                      const std::string& machine,
                                      int64_t cnf_ts) {
  crossdesk::ticket::PopProof proof;
  proof.cnf_ts = cnf_ts;
  proof.cnf_sig = B64UrlEncode(SignEd25519(signer, Canonical(jti, machine, cnf_ts)));
  return proof;
}

// --- bridge C1（bridge-ticket.md §3/§10）---

constexpr const char* kBridgeRendezvous = "brg-Q6FU0K7znAnQlKfrZZR2ag";
constexpr const char* kBridgeSid = "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f";
constexpr const char* kBridgeHost = "bh-3e9c1a72b4f08d51";
constexpr const char* kBridgeWorker = "w-1a2b3c4d";
constexpr const char* kBridgeTarget = "456064246";

std::string BridgeCanonical(const std::string& jti, const std::string& machine,
                            const std::string& bridge_sid,
                            const std::string& target_machine, int64_t cnf_ts) {
  return "lattice-pop-bridge-v1\n" + jti + "\n" + machine + "\n" +
         bridge_sid + "\n" + target_machine + "\n" +
         std::to_string(cnf_ts);
}

crossdesk::ticket::PopProof MakeBridgeProof(const Pkey& signer,
                                            const std::string& jti,
                                            int64_t cnf_ts) {
  crossdesk::ticket::PopProof proof;
  proof.cnf_ts = cnf_ts;
  proof.cnf_sig = B64UrlEncode(SignEd25519(
      signer, BridgeCanonical(jti, kBridgeRendezvous, kBridgeSid, kBridgeTarget,
                              cnf_ts)));
  return proof;
}

json BridgeClaimsFor(const std::string& jti, int64_t now,
                     const Pkey& client_key) {
  return json{{"iss", "https://issuer.test"},
              {"aud", "crossdesk-bridge"},
              {"sub", "user-123"},
              {"sid", "sid-123"},
              {"bridge_sid", kBridgeSid},
              {"bridge_host", kBridgeHost},
              {"worker_id", kBridgeWorker},
              {"machine", kBridgeRendezvous},
              {"target_machine", kBridgeTarget},
              {"jti", jti},
              {"perms", {"view", "input"}},
              {"transport", "bridge"},
              {"policy_version", 7},
              {"cnf", CnfJwk(client_key)},
              {"iat", now - 1},
              {"nbf", now - 1},
              {"exp", now + 300}};
}

// --- bridge C2（bridge-ticket.md §4/§10.1）：host 注册票 ---

json BridgeHostClaimsFor(const std::string& jti, int64_t now,
                         const Pkey& worker_key) {
  return json{{"iss", "https://issuer.test"},
              {"aud", "crossdesk-bridge-host"},
              {"sub", std::string("bridge:") + kBridgeHost},
              {"sid", "sid-123"},
              {"bridge_sid", kBridgeSid},
              {"bridge_host", kBridgeHost},
              {"worker_id", kBridgeWorker},
              {"machine", kBridgeRendezvous},
              {"target_machine", kBridgeTarget},
              {"jti", jti},
              {"cnf", CnfJwk(worker_key)},
              {"iat", now - 1},
              {"nbf", now - 1},
              {"exp", now + 60}};
}

// --- hop A C3（bridge-ticket.md §5）：bridge→容器的 join 票 ---
// aud 保持 crossdesk-host（旧容器零改动），用 sub=bridge:<bridge_host> 标识
// bridge 特权主体；bridge_sid/bridge_host/worker_id 是控制面签名的附加声明，
// machine 是本容器设备 id（= target_machine），PoP 用 v1 canonical（§5.1）。
json ContainerJoinClaimsFor(const std::string& jti, int64_t now,
                            const Pkey& worker_key,
                            const std::string& container_machine) {
  return json{{"iss", "https://issuer.test"},
              {"aud", "crossdesk-host"},
              {"sub", std::string("bridge:") + kBridgeHost},
              {"sid", "sid-123"},
              {"bridge_sid", kBridgeSid},
              {"bridge_host", kBridgeHost},
              {"worker_id", kBridgeWorker},
              {"machine", container_machine},
              {"jti", jti},
              {"perms", {"view", "input"}},
              {"cnf", CnfJwk(worker_key)},
              {"iat", now - 1},
              {"nbf", now - 1},
              {"exp", now + 60}};
}

// 契约 §1.2 冻结的 ID 形状生成器（并发测试要一批互不相同的合法 id）。
std::string MakeRendezvousId(uint64_t seed) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  uint64_t value = seed * 0x9E3779B97F4A7C15ULL + 0x5DEECE66DULL;
  std::string out = "brg-";
  for (int i = 0; i < 22; ++i) {
    out.push_back(kAlphabet[value & 63u]);
    value = (value >> 6) | (value << 58);
  }
  return out;
}

std::string MakeBridgeHostId(uint64_t seed) {
  std::string out = "bh-";
  for (int i = 15; i >= 0; --i) {
    const unsigned nibble = static_cast<unsigned>((seed >> (i * 4)) & 0xFu);
    out.push_back(static_cast<char>(nibble < 10 ? '0' + nibble : 'a' + nibble - 10));
  }
  return out;
}

std::string MakeBridgeSid(uint64_t seed) {
  // bs- + UUIDv4（版本位 4、variant 位 8）。
  char buffer[64];
  const unsigned a = static_cast<unsigned>((seed >> 32) & 0xFFFFFFFFu);
  const unsigned b = static_cast<unsigned>((seed >> 16) & 0xFFFFu);
  const unsigned c = static_cast<unsigned>(seed & 0xFFFFu);
  std::snprintf(buffer, sizeof(buffer),
                "bs-%08x-%04x-4%03x-8%03x-%012llx", a, b, c & 0xFFFu, c & 0xFFFu,
                static_cast<unsigned long long>(seed * 0x9E3779B97F4A7C15ULL) &
                    0xFFFFFFFFFFFFULL);
  return buffer;
}

std::string MakeWorkerId(uint64_t seed) {
  char buffer[16];
  std::snprintf(buffer, sizeof(buffer), "w-%08llx",
                static_cast<unsigned long long>(seed & 0xFFFFFFFFu));
  return buffer;
}

crossdesk::bridge::Registration RegistrationFromResult(
    const crossdesk::ticket::Result& result) {
  crossdesk::bridge::Registration registration;
  registration.rendezvous = result.machine;
  registration.bridge_host = result.bridge_host;
  registration.bridge_sid = result.bridge_sid;
  registration.sid = result.sid;
  registration.target_machine = result.target_machine;
  registration.worker_id = result.worker_id;
  registration.cnf_x = result.cnf_x;
  registration.c2_jti = result.jti;
  registration.expires_at = result.exp;
  return registration;
}

// 把 base64url 字符串（JWT 的某一段，或独立的 cnf_sig）中间改一个字符，
// 仍保持 base64url 合法，用于篡改测试。
std::string TamperSegment(const std::string& encoded, size_t which) {
  std::string tampered = encoded;
  size_t start = 0;
  for (size_t i = 0; i < which; ++i) {
    const size_t dot = tampered.find('.', start);
    if (dot == std::string::npos) return {};
    start = dot + 1;
  }
  size_t end = tampered.find('.', start);
  if (end == std::string::npos) end = tampered.size();
  if (end <= start) return {};
  const size_t position = start + (end - start) / 2;
  tampered[position] = tampered[position] == 'A' ? 'B' : 'A';
  return tampered;
}

}  // namespace

int main() {
  using crossdesk::ticket::Error;
  using crossdesk::ticket::PopProof;
  using crossdesk::ticket::Result;

  const Pkey rsa = MakeRsaKey();
  const Pkey other_rsa = MakeRsaKey();
  const Pkey client = MakeEd25519Key();
  const Pkey attacker = MakeEd25519Key();
  Expect(rsa != nullptr, "generate RSA-2048 ticket signing key");
  Expect(other_rsa != nullptr, "generate a second RSA key for negative tests");
  Expect(client != nullptr, "generate client Ed25519 session key");
  Expect(attacker != nullptr, "generate attacker Ed25519 key");
  if (!rsa || !client || !attacker) return 1;

  const std::filesystem::path temp_dir =
      std::filesystem::temp_directory_path() /
      ("crossdesk_ticket_pop_test_" +
       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  std::filesystem::create_directories(temp_dir);
  const std::filesystem::path pubkey_path = temp_dir / "ticket_pub.pem";
  Expect(WritePublicKeyPem(rsa, pubkey_path), "write ticket public key PEM");
  setenv("CROSSDESK_TICKET_PUBKEY_FILE", pubkey_path.string().c_str(), 1);
  unsetenv("CROSSDESK_TICKET_AUD");
  unsetenv("CROSSDESK_TICKET_ISSUER");
  unsetenv("CROSSDESK_TICKET_KID");

  const std::string machine = "456064246";
  const std::string other_machine = "123123123";

  const auto claims_for = [&](const std::string& jti, int64_t now) {
    return json{{"iss", "https://issuer.test"},
                {"aud", "crossdesk-host"},
                {"sub", "user-123"},
                {"machine", machine},
                {"jti", jti},
                {"sid", "sid-123"},
                {"perms", {"view", "input"}},
                {"cnf", CnfJwk(client)},
                {"iat", now - 1},
                {"nbf", now - 1},
                {"exp", now + 300}};
  };
  const auto verify_with = [&](const std::string& jwt, const PopProof& proof,
                               const std::string& target) {
    return crossdesk::ticket::Verify(jwt, target, proof);
  };
  const auto verify = [&](const std::string& jwt, const PopProof& proof) {
    return verify_with(jwt, proof, machine);
  };

  // 1. 正向：合法票据 + 正确 PoP。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    const Result result = verify(jwt, MakeProof(client, jti, machine, now));
    Expect(result.ok(), "valid ticket and PoP are accepted");
    Expect(result.jti == jti, "accepted result carries the jti");
    Expect(result.machine == machine, "accepted result carries the machine");
    Expect(result.sid == "sid-123", "accepted result carries sid for audit");
    Expect(result.user_id == "user-123", "accepted result carries sub for audit");
    Expect(std::string(crossdesk::ticket::ErrorCode(result.error)).empty(),
           "successful verification has an empty error code");
  }

  // 2. 正向：时钟偏差窗口内（exp 已过 30s、nbf 未到 30s）仍接受。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    json claims = claims_for(jti, now);
    claims["exp"] = now - 30;
    claims["nbf"] = now + 30;
    const Result result =
        verify(MakeJwt(claims, rsa), MakeProof(client, jti, machine, now));
    Expect(result.ok(), "±60s clock skew is tolerated on exp/nbf");
  }

  // 3. 重放：同一 jti 第二次 join 被拒（同进程去重）。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    const PopProof proof = MakeProof(client, jti, machine, now);
    Expect(verify(jwt, proof).ok(), "first join with a fresh jti is accepted");
    ExpectError(verify(jwt, proof), Error::kTicketReplay,
                "replaying the same jti is rejected");
  }

  // 4. 失败的 PoP 不消耗 jti：过期签名失败后，同一票据可用新签名重试。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    ExpectError(verify(jwt, MakeProof(client, jti, machine, now - 3600)),
                Error::kCnfStale, "stale cnf_ts is rejected");
    Expect(verify(jwt, MakeProof(client, jti, machine, now)).ok(),
           "a failed PoP does not consume the jti");
  }

  // 5. 缺少 / 畸形票据。
  ExpectError(verify("", MakeProof(client, "x", machine, NowSeconds())),
              Error::kTicketRequired, "empty ticket is TICKET_REQUIRED");
  ExpectError(verify("not-a-jwt", PopProof{}), Error::kTicketInvalid,
              "credential without JWT shape is invalid");
  ExpectError(verify("a.b.c", PopProof{}), Error::kTicketInvalid,
              "JWT with undecodable segments is invalid");
  ExpectError(verify(std::string(8193, 'a'), PopProof{}),
              Error::kTicketInvalid, "ticket larger than 8 KB is invalid");
  ExpectError(verify_with(MakeJwt(claims_for(NextJti(), NowSeconds()), rsa),
                          PopProof{}, other_machine),
              Error::kTicketInvalid, "machine mismatch is TICKET_INVALID");

  // 6. alg / kid 声明。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    json header = Header();
    header["alg"] = "HS256";
    ExpectError(verify(MakeJwtWithHeader(header, claims_for(jti, now), rsa),
                       MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "non-RS256 alg is rejected");
    header["alg"] = "RS256";
    header["kid"] = "another-key";
    setenv("CROSSDESK_TICKET_KID", "ticket-test-kid", 1);
    ExpectError(verify(MakeJwtWithHeader(header, claims_for(jti, now), rsa),
                       MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "unknown kid is rejected when configured");
    unsetenv("CROSSDESK_TICKET_KID");
    Expect(verify(MakeJwtWithHeader(Header(), claims_for(jti, now), rsa),
                  MakeProof(client, jti, machine, now))
               .ok(),
           "matching kid is accepted when configured");
  }

  // 7. aud / iss 声明（iss 仅在配置期望值时校验）。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    json claims = claims_for(jti, now);
    claims["aud"] = "some-other-service";
    ExpectError(verify(MakeJwt(claims, rsa), MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "unexpected aud is rejected");
    setenv("CROSSDESK_TICKET_ISSUER", "https://issuer.test", 1);
    Expect(verify(MakeJwt(claims_for(jti, now), rsa),
                  MakeProof(client, jti, machine, now))
               .ok(),
           "matching iss is accepted when configured");
    json bad_iss = claims_for(jti, now);
    bad_iss["iss"] = "https://evil.test";
    ExpectError(verify(MakeJwt(bad_iss, rsa),
                       MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "unexpected iss is rejected when configured");
    unsetenv("CROSSDESK_TICKET_ISSUER");
  }

  // 8. 时间窗。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    json expired = claims_for(jti, now);
    expired["exp"] = now - 3600;
    ExpectError(verify(MakeJwt(expired, rsa), MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "expired ticket is rejected");
    json not_yet_valid = claims_for(jti, now);
    not_yet_valid["nbf"] = now + 3600;
    not_yet_valid["exp"] = now + 3900;
    ExpectError(
        verify(MakeJwt(not_yet_valid, rsa), MakeProof(client, jti, machine, now)),
        Error::kTicketInvalid, "not-yet-valid ticket is rejected");
    json too_long = claims_for(jti, now);
    too_long["exp"] = now + 2 * 86400;
    ExpectError(verify(MakeJwt(too_long, rsa), MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "ticket lifetime beyond policy is rejected");
    json no_exp = claims_for(jti, now);
    no_exp.erase("exp");
    ExpectError(verify(MakeJwt(no_exp, rsa), MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "ticket without exp is rejected");
    json no_jti = claims_for(jti, now);
    no_jti.erase("jti");
    ExpectError(verify(MakeJwt(no_jti, rsa), MakeProof(client, jti, machine, now)),
                Error::kTicketInvalid, "ticket without jti is rejected");
  }

  // 9. RS256 签名被篡改 / 换成另一把私钥。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    const PopProof proof = MakeProof(client, jti, machine, now);
    ExpectError(verify(TamperSegment(jwt, 2), proof), Error::kTicketInvalid,
                "tampered ticket signature is rejected");
    ExpectError(verify(MakeJwt(claims_for(jti, now), other_rsa), proof),
                Error::kTicketInvalid,
                "ticket signed by an unknown RSA key is rejected");
  }

  // 10. cnf 声明非法 / 缺失。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const auto proof = MakeProof(client, jti, machine, now);
    json no_cnf = claims_for(jti, now);
    no_cnf.erase("cnf");
    ExpectError(verify(MakeJwt(no_cnf, rsa), proof), Error::kCnfMissing,
                "ticket without cnf is CNF_MISSING");
    json wrong_kty = claims_for(jti, now);
    wrong_kty["cnf"]["kty"] = "EC";
    ExpectError(verify(MakeJwt(wrong_kty, rsa), proof), Error::kCnfMissing,
                "cnf with non-OKP kty is CNF_MISSING");
    json wrong_crv = claims_for(jti, now);
    wrong_crv["cnf"]["crv"] = "X25519";
    ExpectError(verify(MakeJwt(wrong_crv, rsa), proof), Error::kCnfMissing,
                "cnf with non-Ed25519 crv is CNF_MISSING");
    json short_key = claims_for(jti, now);
    short_key["cnf"]["x"] = B64UrlEncode(std::string(31, '\x01'));
    ExpectError(verify(MakeJwt(short_key, rsa), proof), Error::kCnfMissing,
                "cnf x that is not 32 bytes is CNF_MISSING");
  }

  // 11. PoP 证据缺失 / 过期 / 验签失败。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    ExpectError(verify(jwt, PopProof{}), Error::kCnfMissing,
                "missing cnf_sig/cnf_ts is CNF_MISSING");
    PopProof proof = MakeProof(client, jti, machine, now);
    PopProof no_ts = proof;
    no_ts.cnf_ts = 0;
    ExpectError(verify(jwt, no_ts), Error::kCnfMissing,
                "missing cnf_ts is CNF_MISSING");
    ExpectError(verify(jwt, MakeProof(client, jti, machine, now - 3600)),
                Error::kCnfStale, "stale cnf_ts is CNF_STALE");
    ExpectError(verify(jwt, MakeProof(client, jti, machine, now + 3600)),
                Error::kCnfStale, "future cnf_ts is CNF_STALE");
    ExpectError(verify(jwt, MakeProof(attacker, jti, machine, now)),
                Error::kCnfBadSig, "PoP signed by another key is CNF_BAD_SIG");
    // 签名覆盖的 jti 与票据声明不一致（篡改 canonical）。
    ExpectError(verify(jwt, MakeProof(client, NextJti(), machine, now)),
                Error::kCnfBadSig, "signature over a different jti is CNF_BAD_SIG");
    ExpectError(verify(jwt, MakeProof(client, jti, other_machine, now)),
                Error::kCnfBadSig, "signature over a different machine is CNF_BAD_SIG");
    PopProof tampered = proof;
    tampered.cnf_sig = TamperSegment(tampered.cnf_sig, 0);
    ExpectError(verify(jwt, tampered), Error::kCnfBadSig,
                "tampered cnf_sig is CNF_BAD_SIG");
  }

  // 12. 公钥文件缺失 / 非 RSA 时失败关闭（fail closed）。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(claims_for(jti, now), rsa);
    const PopProof proof = MakeProof(client, jti, machine, now);
    const auto key_env = pubkey_path.string();
    const std::filesystem::path ed25519_pem = temp_dir / "ed25519_pub.pem";
    Expect(WritePublicKeyPem(client, ed25519_pem),
           "write non-RSA public key PEM");
    setenv("CROSSDESK_TICKET_PUBKEY_FILE", ed25519_pem.string().c_str(), 1);
    ExpectError(verify(jwt, proof), Error::kTicketInvalid,
                "non-RSA ticket public key fails closed");
    setenv("CROSSDESK_TICKET_PUBKEY_FILE",
           (temp_dir / "missing.pem").string().c_str(), 1);
    ExpectError(verify(jwt, proof), Error::kTicketInvalid,
                "missing ticket public key fails closed");
    setenv("CROSSDESK_TICKET_PUBKEY_FILE", key_env.c_str(), 1);
  }

  // 13. 错误码字符串与凭证形状判断。
  Expect(std::string(crossdesk::ticket::ErrorCode(Error::kTicketRequired)) ==
             "TICKET_REQUIRED",
         "ErrorCode maps TICKET_REQUIRED");
  Expect(std::string(crossdesk::ticket::ErrorCode(Error::kCnfBadSig)) ==
             "CNF_BAD_SIG",
         "ErrorCode maps CNF_BAD_SIG");
  Expect(crossdesk::ticket::LooksLikeTicket(
             MakeJwt(claims_for(NextJti(), NowSeconds()), rsa)),
         "LooksLikeTicket recognizes a JWT");
  Expect(!crossdesk::ticket::LooksLikeTicket("123456"),
         "LooksLikeTicket rejects a six-digit password");

  // 14. bridge C1：aud=crossdesk-bridge + v2 canonical 正向。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const std::string jwt = MakeJwt(BridgeClaimsFor(jti, now, client), rsa);
    const auto proof = MakeBridgeProof(client, jti, now);
    const Result result =
        crossdesk::ticket::Verify(jwt, kBridgeRendezvous, proof);
    Expect(result.ok(), "valid bridge C1 ticket and v2 PoP are accepted");
    Expect(result.is_bridge(), "C1 result is on the bridge path");
    Expect(result.mode == crossdesk::ticket::Mode::kBridge,
           "C1 result mode is kBridge");
    Expect(result.jti == jti, "C1 result carries the jti");
    Expect(result.bridge_sid == kBridgeSid, "C1 result carries bridge_sid");
    Expect(result.bridge_host == kBridgeHost, "C1 result carries bridge_host");
    Expect(result.worker_id == kBridgeWorker, "C1 result carries worker_id");
    Expect(result.target_machine == kBridgeTarget,
           "C1 result carries target_machine");
    Expect(result.user_id == "user-123", "C1 result carries sub for owner check");
    Expect(result.perms.size() == 2 && result.perms[0] == "view" &&
               result.perms[1] == "input",
           "C1 result carries the frozen perms");
    Expect(result.transport == "bridge", "C1 result carries transport");
    Expect(std::string(crossdesk::ticket::ErrorCode(result.error)).empty(),
           "accepted bridge C1 has an empty error code");

    // canonical 固定向量（与 contracts/bridge-ticket.md §3.6 / 控制面测试一致）。
    Expect(crossdesk::ticket::PopCanonicalV2(
               "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11", kBridgeRendezvous,
               kBridgeSid, kBridgeTarget, 1796369960) ==
               "lattice-pop-bridge-v1\n0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11\n" +
                   std::string(kBridgeRendezvous) + "\n" +
                   std::string(kBridgeSid) + "\n" + std::string(kBridgeTarget) +
                   "\n1796369960",
           "v2 canonical string is pinned to the contract");
    Expect(crossdesk::ticket::PopCanonicalV1(
               "5d7e9f1a-3b5c-4d7e-8f0a-1b3c5d7e9f2a", "456064246", 1796369975) ==
               "lattice-pop-v1\n5d7e9f1a-3b5c-4d7e-8f0a-1b3c5d7e9f2a\n456064246\n1796369975",
           "v1 canonical string is unchanged");
  }

  // 15. bridge C1 负向：canonical 混淆、声明缺失/非法、replay。
  {
    const int64_t now = NowSeconds();
    const std::string jti = NextJti();
    const json claims = BridgeClaimsFor(jti, now, client);
    const std::string jwt = MakeJwt(claims, rsa);

    // 用 v1 canonical 签 C1：域分离必须验签失败（v1-canonical-confusion）。
    PopProof v1_proof;
    v1_proof.cnf_ts = now;
    v1_proof.cnf_sig =
        B64UrlEncode(SignEd25519(client, Canonical(jti, kBridgeRendezvous, now)));
    ExpectError(crossdesk::ticket::Verify(jwt, kBridgeRendezvous, v1_proof),
                Error::kCnfBadSig,
                "v1 canonical signature on a bridge C1 is CNF_BAD_SIG");
    const auto good_proof = MakeBridgeProof(client, jti, now);
    // machine 不是 rendezvous（直连票混入 bridge 路径）。
    ExpectError(crossdesk::ticket::Verify(jwt, "456064246", good_proof),
                Error::kTicketInvalid,
                "bridge C1 machine must be a rendezvous id");
    // 缺 bridge_sid / target_machine / perms / view。
    for (const char* field :
         {"bridge_sid", "bridge_host", "worker_id", "target_machine", "perms"}) {
      json broken = claims;
      broken.erase(field);
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(broken, rsa), kBridgeRendezvous, good_proof),
                  Error::kTicketInvalid,
                  std::string("bridge C1 without ") + field + " is rejected");
    }
    json non_rendezvous = claims;
    non_rendezvous["machine"] = "456064246";
    ExpectError(crossdesk::ticket::Verify(MakeJwt(non_rendezvous, rsa),
                                          "456064246", good_proof),
                Error::kTicketInvalid, "non-brg machine claim is rejected");
    json bridge_sub = claims;
    bridge_sub["sub"] = std::string("bridge:") + kBridgeHost;
    ExpectError(crossdesk::ticket::Verify(MakeJwt(bridge_sub, rsa),
                                          kBridgeRendezvous, good_proof),
                Error::kTicketInvalid,
                "client C1 with a privileged bridge subject is rejected");
    json no_view = claims;
    no_view["perms"] = {"input"};
    ExpectError(crossdesk::ticket::Verify(MakeJwt(no_view, rsa),
                                          kBridgeRendezvous, good_proof),
                Error::kTicketInvalid, "C1 without view permission is rejected");
    json unknown_perm = claims;
    unknown_perm["perms"] = {"view", "admin"};
    ExpectError(crossdesk::ticket::Verify(MakeJwt(unknown_perm, rsa),
                                          kBridgeRendezvous, good_proof),
                Error::kTicketInvalid, "unknown C1 permission is rejected");
    // 非法 bridge_sid / worker_id 形状。
    json bad_sid = claims;
    bad_sid["bridge_sid"] = "bs-not-a-uuid";
    ExpectError(crossdesk::ticket::Verify(MakeJwt(bad_sid, rsa),
                                          kBridgeRendezvous, good_proof),
                Error::kTicketInvalid, "malformed bridge_sid is rejected");
    json bad_worker = claims;
    bad_worker["worker_id"] = "w-XYZ";
    ExpectError(crossdesk::ticket::Verify(MakeJwt(bad_worker, rsa),
                                          kBridgeRendezvous, good_proof),
                Error::kTicketInvalid, "malformed worker_id is rejected");
    // 重放：同一 jti 第二次 join。
    Expect(crossdesk::ticket::Verify(jwt, kBridgeRendezvous,
                                     MakeBridgeProof(client, jti, now))
               .ok(),
           "first bridge C1 join is accepted");
    ExpectError(crossdesk::ticket::Verify(jwt, kBridgeRendezvous,
                                          MakeBridgeProof(client, jti, now)),
                Error::kTicketReplay, "replayed bridge C1 jti is rejected");
  }

  // 16. rendezvous 注册表（C2 注册 / C1 元组一致性 / 注销）。
  {
    using crossdesk::bridge::JoinCheck;
    using crossdesk::bridge::RegisterError;
    using crossdesk::bridge::Registration;
    using crossdesk::bridge::RendezvousRegistry;
    const int64_t now = NowSeconds();
    RendezvousRegistry& registry = RendezvousRegistry::Instance();

    Registration registration;
    registration.rendezvous = kBridgeRendezvous;
    registration.bridge_host = kBridgeHost;
    registration.bridge_sid = kBridgeSid;
    registration.sid = "sid-123";
    registration.target_machine = kBridgeTarget;
    registration.worker_id = kBridgeWorker;
    registration.cnf_x = B64UrlEncode(RawPublicKey(client));
    registration.c2_jti = NextJti();
    registration.expires_at = now + 60;

    Expect(registry.Register(registration, now).ok(),
           "valid C2 registration is accepted");
    Expect(registry.Size() == 1, "one rendezvous is registered");
    Registration stored;
    Expect(registry.Lookup(kBridgeRendezvous, &stored) &&
               stored.bridge_host == kBridgeHost,
           "registered rendezvous is queryable");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", kBridgeTarget, now) == JoinCheck::kOk,
           "matching C1 tuple passes the second check");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, "bh-0000000000000000",
                              "sid-123", kBridgeTarget, now) ==
               JoinCheck::kHostMismatch,
           "wrong bridge_host is a host mismatch");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-other", kBridgeTarget, now) ==
               JoinCheck::kSessionMismatch,
           "wrong sid is a session mismatch");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", "999999999", now) ==
               JoinCheck::kTargetMismatch,
           "wrong target_machine is a target mismatch");
    Expect(registry.CheckJoin("brg-1111111111111111111111", kBridgeSid,
                              kBridgeHost, "sid-123", kBridgeTarget, now) ==
               JoinCheck::kNotRegistered,
           "unknown rendezvous is not registered");

    // C2 jti 一次性（重放 → TICKET_REPLAY）。
    Registration replay = registration;
    replay.c2_jti = registration.c2_jti;
    Expect(registry.Register(replay, now).error == RegisterError::kReplay,
           "replayed C2 jti is rejected");
    // 一人一主：别的 host 注册同一 rendezvous → conflict。
    Registration other_host = registration;
    other_host.bridge_host = "bh-0123456789abcdef";
    other_host.c2_jti = NextJti();
    Expect(registry.Register(other_host, now).error ==
               RegisterError::kRendezvousConflict,
           "another host cannot register the same rendezvous");
    // 同 host 新 bridge_sid 重注册（重连）覆盖旧记录。
    Registration reconnect = registration;
    reconnect.bridge_sid = "bs-00000000-0000-4000-8000-000000000000";
    reconnect.c2_jti = NextJti();
    Expect(registry.Register(reconnect, now).ok(),
           "the same host may re-register with a new bridge_sid");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", kBridgeTarget, now) ==
               JoinCheck::kSessionMismatch,
           "the old C1 tuple no longer matches after a reconnect");
    // 注册者才能注销。
    Expect(!registry.Unregister(kBridgeRendezvous, "bh-0123456789abcdef"),
           "a foreign host cannot unregister the rendezvous");
    Expect(registry.Unregister(kBridgeRendezvous, kBridgeHost),
           "the registering host can unregister");
    Expect(registry.Size() == 0, "unregister removes the record");
    // 非法字段 fail closed。
    Registration invalid = registration;
    invalid.c2_jti = NextJti();
    invalid.target_machine = "not-numeric";
    Expect(registry.Register(invalid, now).error == RegisterError::kInvalidArgument,
           "invalid registration payload is rejected");
  }

  // 17. bridge C2：aud=crossdesk-bridge-host + v2 canonical（§4.1/§10.1）。
  {
    const int64_t now = NowSeconds();
    const Pkey worker_key = MakeEd25519Key();
    Expect(worker_key != nullptr, "generate C2 worker Ed25519 session key");
    const auto host_claims = [&](const std::string& jti_value) {
      return BridgeHostClaimsFor(jti_value, now, worker_key);
    };
    const auto host_proof = [&](const std::string& jti_value) {
      return MakeBridgeProof(worker_key, jti_value, now);
    };
    const auto verify_host = [&](const std::string& token,
                                 const std::string& machine,
                                 const std::string& jti_value) {
      return crossdesk::ticket::Verify(token, machine, host_proof(jti_value));
    };

    // 正向：C2 注册报文没有 join 的 transmission id，machine 传空表示用票据声明。
    const std::string jti = NextJti();
    const Result result = verify_host(MakeJwt(host_claims(jti), rsa), "", jti);
    Expect(result.ok(),
           "valid C2 bridge host ticket and v2 PoP are accepted without a "
           "join machine");
    Expect(result.mode == crossdesk::ticket::Mode::kBridgeHost,
           "C2 result mode is kBridgeHost");
    Expect(result.is_bridge_host(), "C2 result is on the bridge host path");
    Expect(!result.is_bridge(), "C2 result is not a client join ticket");
    Expect(result.machine == kBridgeRendezvous,
           "C2 result carries the rendezvous machine id");
    Expect(result.bridge_sid == kBridgeSid, "C2 result carries bridge_sid");
    Expect(result.bridge_host == kBridgeHost, "C2 result carries bridge_host");
    Expect(result.worker_id == kBridgeWorker, "C2 result carries worker_id");
    Expect(result.target_machine == kBridgeTarget,
           "C2 result carries target_machine");
    Expect(result.user_id == std::string("bridge:") + kBridgeHost,
           "C2 result carries the privileged bridge subject");
    Expect(result.sid == "sid-123", "C2 result carries sid for the registry");
    Expect(result.exp == now + 60, "C2 result carries exp for the registry");
    Expect(result.cnf_x == B64UrlEncode(RawPublicKey(worker_key)),
           "C2 result carries the worker cnf.x for the registration tuple");

    const std::string matching_jti = NextJti();
    Expect(verify_host(MakeJwt(host_claims(matching_jti), rsa),
                       kBridgeRendezvous, matching_jti)
               .ok(),
           "C2 with a matching expected machine is accepted");
    const std::string wrong_machine_jti = NextJti();
    ExpectError(verify_host(MakeJwt(host_claims(wrong_machine_jti), rsa),
                            "brg-1111111111111111111111", wrong_machine_jti),
                Error::kTicketInvalid,
                "C2 with a different expected machine is rejected");

    // C1 是 join 票：注册路径（空 machine）必须拒绝，不能拿来注册。
    const std::string c1_jti = NextJti();
    ExpectError(crossdesk::ticket::Verify(
                    MakeJwt(BridgeClaimsFor(c1_jti, now, client), rsa), "",
                    MakeBridgeProof(client, c1_jti, now)),
                Error::kTicketInvalid,
                "C1 ticket with an empty join machine is rejected");

    // C2 用 v1 canonical 签名 → CNF_BAD_SIG（domain separation）。
    const std::string canon_jti = NextJti();
    PopProof v1_proof;
    v1_proof.cnf_ts = now;
    v1_proof.cnf_sig = B64UrlEncode(
        SignEd25519(worker_key, Canonical(canon_jti, kBridgeRendezvous, now)));
    ExpectError(crossdesk::ticket::Verify(MakeJwt(host_claims(canon_jti), rsa),
                                          "", v1_proof),
                Error::kCnfBadSig,
                "v1 canonical signature on a C2 ticket is CNF_BAD_SIG");

    // sub 不是 bridge 特权主体 / 与 bridge_host 声明不一致。
    {
      const std::string user_sub_jti = NextJti();
      json claims = host_claims(user_sub_jti);
      claims["sub"] = "user-123";
      ExpectError(verify_host(MakeJwt(claims, rsa), "", user_sub_jti),
                  Error::kTicketInvalid,
                  "C2 without a privileged bridge subject is rejected");
      json mismatch = host_claims(NextJti());
      mismatch["sub"] = std::string("bridge:") + "bh-0123456789abcdef";
      const std::string mismatch_jti =
          mismatch["jti"].get<std::string>();
      ExpectError(verify_host(MakeJwt(mismatch, rsa), "", mismatch_jti),
                  Error::kTicketInvalid,
                  "C2 subject that does not match bridge_host is rejected");
    }
    // machine 不是 rendezvous。
    {
      json non_rendezvous = host_claims(NextJti());
      non_rendezvous["machine"] = "456064246";
      const std::string machine_jti = non_rendezvous["jti"].get<std::string>();
      ExpectError(verify_host(MakeJwt(non_rendezvous, rsa), "", machine_jti),
                  Error::kTicketInvalid,
                  "C2 machine must be a rendezvous id");
    }
    // 缺冻结声明。
    for (const char* field :
         {"bridge_sid", "bridge_host", "worker_id", "target_machine", "sid"}) {
      const std::string field_jti = NextJti();
      json broken = host_claims(field_jti);
      broken.erase(field);
      ExpectError(verify_host(MakeJwt(broken, rsa), "", field_jti),
                  Error::kTicketInvalid,
                  std::string("C2 without ") + field + " is rejected");
    }
    // 过期 / 期限超策略。
    {
      json expired = host_claims(NextJti());
      expired["exp"] = now - 3600;
      const std::string expired_jti = expired["jti"].get<std::string>();
      ExpectError(verify_host(MakeJwt(expired, rsa), "", expired_jti),
                  Error::kTicketInvalid, "expired C2 is rejected");
      json too_long = host_claims(NextJti());
      too_long["exp"] = now + 2 * 86400;
      const std::string long_jti = too_long["jti"].get<std::string>();
      ExpectError(verify_host(MakeJwt(too_long, rsa), "", long_jti),
                  Error::kTicketInvalid,
                  "C2 lifetime beyond policy is rejected");
    }
    // 同一个 C2 jti 不能复用（一次性注册动作）。
    {
      const std::string replay_jti = NextJti();
      const std::string replay_ticket = MakeJwt(host_claims(replay_jti), rsa);
      Expect(verify_host(replay_ticket, "", replay_jti).ok(),
             "first C2 registration with a fresh jti is accepted");
      ExpectError(verify_host(replay_ticket, "", replay_jti),
                  Error::kTicketReplay, "replayed C2 jti is rejected");
    }
  }

  // 18. C2 验签 → 注册表 → C1 join 校验：注册/注销/超时/并发（§3.4 #4/#11/#12）。
  {
    using crossdesk::bridge::JoinCheck;
    using crossdesk::bridge::RegisterError;
    using crossdesk::bridge::Registration;
    using crossdesk::bridge::RegisterResult;
    using crossdesk::bridge::RendezvousRegistry;
    const int64_t now = NowSeconds();
    RendezvousRegistry& registry = RendezvousRegistry::Instance();
    Expect(registry.Size() == 0, "registry starts empty");
    const Pkey worker_key = MakeEd25519Key();
    const auto c2_verify = [&](const std::string& jti_value) {
      return crossdesk::ticket::Verify(
          MakeJwt(BridgeHostClaimsFor(jti_value, now, worker_key), rsa), "",
          MakeBridgeProof(worker_key, jti_value, now));
    };

    // 注册：C2 验签结果直接映射为注册元组（与信令层接线一致）。
    const std::string c2_jti = NextJti();
    const Result c2 = c2_verify(c2_jti);
    Expect(c2.ok(), "C2 registration ticket verifies");
    const Registration registration = RegistrationFromResult(c2);
    const RegisterResult registered = registry.Register(registration, now);
    Expect(registered.ok(), "verified C2 registers the rendezvous");
    Expect(registered.expires_at > now,
           "register result carries the retention deadline");
    Expect(registry.Size() == 1, "one rendezvous is registered");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", kBridgeTarget, now) == JoinCheck::kOk,
           "matching C1 tuple passes after C2 registration");

    // C1 验签通过但 rendezvous 未注册：服务端必须拒绝（§3.4 #4）。
    const std::string other_rendezvous = MakeRendezvousId(42);
    json other_claims = BridgeClaimsFor(NextJti(), now, client);
    other_claims["machine"] = other_rendezvous;
    const std::string other_jti = other_claims["jti"].get<std::string>();
    PopProof other_proof;
    other_proof.cnf_ts = now;
    other_proof.cnf_sig = B64UrlEncode(SignEd25519(
        client, BridgeCanonical(other_jti, other_rendezvous, kBridgeSid,
                                kBridgeTarget, now)));
    const Result other_c1 = crossdesk::ticket::Verify(
        MakeJwt(other_claims, rsa), other_rendezvous, other_proof);
    Expect(other_c1.ok(),
           "C1 for an unregistered rendezvous still verifies (server check "
           "must reject it)");
    Expect(registry.CheckJoin(other_rendezvous, other_c1.bridge_sid,
                              other_c1.bridge_host, other_c1.sid,
                              other_c1.target_machine,
                              now) == JoinCheck::kNotRegistered,
           "C1 for an unregistered rendezvous is rejected as not registered");
    Expect(std::string(crossdesk::bridge::JoinCheckCode(
               JoinCheck::kNotRegistered)) == "BRIDGE_SESSION_MISMATCH",
           "not-registered maps to a stable server-side error code");

    // 元组不一致（§3.4 #11/#12）。
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", "999999999",
                              now) == JoinCheck::kTargetMismatch,
           "C1 target_machine mismatch is rejected");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-other", kBridgeTarget,
                              now) == JoinCheck::kSessionMismatch,
           "C1 sid mismatch is rejected");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, "bh-0000000000000000",
                              "sid-123", kBridgeTarget,
                              now) == JoinCheck::kHostMismatch,
           "C1 bridge_host mismatch is rejected");

    // C2 jti 一次性：同一 jti 即使换 rendezvous 也不能注册。
    {
      Registration replay = registration;
      replay.rendezvous = MakeRendezvousId(7);
      Expect(registry.Register(replay, now).error == RegisterError::kReplay,
             "replayed C2 jti is rejected across rendezvous");
    }
    // 注销：注销后该 rendezvous 的 C1 join 必须被拒。
    Expect(registry.Unregister(kBridgeRendezvous, kBridgeHost),
           "the registering host can unregister");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", kBridgeTarget,
                              now) == JoinCheck::kNotRegistered,
           "unregister removes the C1 registration");
    // 新 C2 票可重新注册（重连/重试语义）。
    const Result re_c2 = c2_verify(NextJti());
    Expect(re_c2.ok(), "a re-registration C2 ticket verifies");
    Expect(registry.Register(RegistrationFromResult(re_c2), now).ok(),
           "the same rendezvous can be re-registered with a new C2 jti");
    // 超时清理：注册记录与会话同寿，防御性保留上限到期后被 sweep。
    Expect(registry.Sweep(now + 86401) >= 1,
           "sweep removes expired registrations");
    Expect(registry.Size() == 0, "expired registration is gone");
    Expect(registry.CheckJoin(kBridgeRendezvous, kBridgeSid, kBridgeHost,
                              "sid-123", kBridgeTarget,
                              now + 86402) == JoinCheck::kNotRegistered,
           "expired registration no longer validates C1 joins");

    // 并发：不同 rendezvous 同时注册，互不串话；清理后为空。
    {
      constexpr int kWorkers = 16;
      std::vector<Registration> regs;
      regs.reserve(kWorkers);
      for (int i = 0; i < kWorkers; ++i) {
        Registration entry;
        entry.rendezvous = MakeRendezvousId(1000 + static_cast<uint64_t>(i));
        entry.bridge_host = MakeBridgeHostId(1000 + static_cast<uint64_t>(i));
        entry.bridge_sid = MakeBridgeSid(1000 + static_cast<uint64_t>(i));
        entry.sid = "sid-concurrent-" + std::to_string(i);
        entry.target_machine = kBridgeTarget;
        entry.worker_id = MakeWorkerId(1000 + static_cast<uint64_t>(i));
        entry.cnf_x = B64UrlEncode(RawPublicKey(worker_key));
        entry.c2_jti = NextJti();
        entry.expires_at = now + 60;
        regs.push_back(entry);
      }
      std::vector<int> results(kWorkers, -1);
      std::vector<std::thread> threads;
      threads.reserve(kWorkers);
      for (int i = 0; i < kWorkers; ++i) {
        threads.emplace_back([&registry, &regs, &results, now, i] {
          results[i] = static_cast<int>(registry.Register(regs[i], now).error);
        });
      }
      for (auto& thread : threads) thread.join();
      int succeeded = 0;
      for (const int code : results)
        succeeded += code == static_cast<int>(RegisterError::kNone);
      Expect(succeeded == kWorkers,
             "concurrent registrations of distinct rendezvous all succeed");
      Expect(registry.Size() == static_cast<size_t>(kWorkers),
             "concurrency does not lose registrations");
      for (int i = 0; i < kWorkers; ++i) {
        Expect(registry.CheckJoin(regs[i].rendezvous, regs[i].bridge_sid,
                                  regs[i].bridge_host, regs[i].sid,
                                  regs[i].target_machine,
                                  now) == JoinCheck::kOk,
               "each concurrent registration keeps its own C1 tuple");
        Expect(registry.Unregister(regs[i].rendezvous, regs[i].bridge_host),
               "concurrent registration can be unregistered");
      }
    }

    // 并发：多个 host 抢同一个 rendezvous，一人一主只允许一个成功。
    {
      const std::string contested = MakeRendezvousId(9999);
      constexpr int kContenders = 8;
      std::vector<Registration> contenders;
      std::vector<std::string> jtis;
      contenders.reserve(kContenders);
      jtis.reserve(kContenders);
      for (int i = 0; i < kContenders; ++i) {
        Registration entry;
        entry.rendezvous = contested;
        entry.bridge_host = MakeBridgeHostId(5000 + static_cast<uint64_t>(i));
        entry.bridge_sid = MakeBridgeSid(5000 + static_cast<uint64_t>(i));
        entry.sid = "sid-contested";
        entry.target_machine = kBridgeTarget;
        entry.worker_id = MakeWorkerId(5000 + static_cast<uint64_t>(i));
        entry.cnf_x = B64UrlEncode(RawPublicKey(worker_key));
        jtis.push_back(NextJti());
        entry.c2_jti = jtis.back();
        entry.expires_at = now + 60;
        contenders.push_back(entry);
      }
      std::vector<int> results(kContenders, -1);
      std::vector<std::thread> threads;
      threads.reserve(kContenders);
      for (int i = 0; i < kContenders; ++i) {
        threads.emplace_back(
            [&registry, &contenders, &results, now, i] {
              results[i] = static_cast<int>(
                  registry.Register(contenders[i], now).error);
            });
      }
      for (auto& thread : threads) thread.join();
      int winners = 0;
      int conflicts = 0;
      int winner = -1;
      for (int i = 0; i < kContenders; ++i) {
        if (results[i] == static_cast<int>(RegisterError::kNone)) {
          ++winners;
          winner = i;
        } else if (results[i] ==
                   static_cast<int>(RegisterError::kRendezvousConflict)) {
          ++conflicts;
        }
      }
      Expect(winners == 1, "only one host wins a contended rendezvous");
      Expect(conflicts == kContenders - 1,
             "the other hosts see BRIDGE_RENDEZVOUS_CONFLICT");
      Expect(winner >= 0 &&
                 registry.Unregister(contested,
                                     contenders[winner].bridge_host),
             "the winning host can unregister the contested rendezvous");
      Expect(registry.Size() == 0, "registry is empty after cleanup");
    }
  }

  // 19. hop A C3：aud=crossdesk-host + sub=bridge:<bh> 的容器 join 票（§5）。
  {
    const int64_t now = NowSeconds();
    const std::string container_machine = machine;  // C3.machine = 容器设备 id
    const auto c3_claims = [&](const std::string& jti_value) {
      return ContainerJoinClaimsFor(jti_value, now, client, container_machine);
    };
    const auto c3_verify = [&](const std::string& jti_value,
                               const std::string& machine_id) {
      return crossdesk::ticket::Verify(
          MakeJwt(c3_claims(jti_value), rsa), machine_id,
          MakeProof(client, jti_value, machine_id, now));
    };

    // 正向：验签通过；与旧直连票/ C1 区分，bridge 声明来自已验签 claims，
    // target_machine 取 machine（容器设备 id）。
    const std::string c3_jti = NextJti();
    const Result c3 = c3_verify(c3_jti, container_machine);
    Expect(c3.ok(), "valid C3 container join ticket and v1 PoP are accepted");
    Expect(!c3.is_bridge(), "C3 result is not a client bridge join ticket");
    Expect(!c3.is_bridge_host(), "C3 result is not a bridge host ticket");
    Expect(c3.is_container_join(), "C3 result is flagged as a container join");
    Expect(c3.mode == crossdesk::ticket::Mode::kDirect,
           "C3 keeps the direct aud/verification path");
    Expect(c3.jti == c3_jti, "C3 result carries the jti");
    Expect(c3.user_id == std::string("bridge:") + kBridgeHost,
           "C3 result carries the privileged bridge subject");
    Expect(c3.bridge_sid == kBridgeSid,
           "C3 result carries bridge_sid for the relay binding");
    Expect(c3.bridge_host == kBridgeHost,
           "C3 result carries bridge_host for the relay binding");
    Expect(c3.worker_id == kBridgeWorker,
           "C3 result carries worker_id for the relay binding");
    Expect(c3.target_machine == container_machine,
           "C3 target_machine is the container device id");
    Expect(c3.exp == now + 60, "C3 result carries exp");

    // 旧直连票行为不变：没有 bridge 声明，不进入 C3 路径（报文/转发均不变）。
    {
      const std::string jti = NextJti();
      const Result legacy = crossdesk::ticket::Verify(
          MakeJwt(claims_for(jti, now), rsa), machine,
          MakeProof(client, jti, machine, now));
      Expect(legacy.ok(), "legacy direct ticket is still accepted");
      Expect(!legacy.is_container_join() && legacy.bridge_sid.empty(),
             "legacy direct ticket is not a C3 container join");
    }

    // 冻结附加声明缺失/形状非法 → TICKET_INVALID（fail closed）。
    for (const char* field : {"bridge_sid", "bridge_host", "worker_id"}) {
      const std::string jti = NextJti();
      json claims = c3_claims(jti);
      claims.erase(field);
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(claims, rsa), container_machine,
                      MakeProof(client, jti, container_machine, now)),
                  Error::kTicketInvalid,
                  std::string("C3 without ") + field + " is rejected");
    }
    {
      const std::string jti = NextJti();
      json claims = c3_claims(jti);
      claims["bridge_sid"] = "bs-not-a-uuid";
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(claims, rsa), container_machine,
                      MakeProof(client, jti, container_machine, now)),
                  Error::kTicketInvalid,
                  "C3 with a malformed bridge_sid is rejected");
      claims = c3_claims(NextJti());
      claims["worker_id"] = "worker-1";
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(claims, rsa), container_machine,
                      MakeProof(client, claims["jti"].get<std::string>(),
                                container_machine, now)),
                  Error::kTicketInvalid,
                  "C3 with a malformed worker_id is rejected");
    }

    // sub 必须等于 bridge:<bridge_host>（§5.1/§7 D7）。
    {
      const std::string jti = NextJti();
      json claims = c3_claims(jti);
      claims["sub"] = "bridge:bh-0000000000000000";
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(claims, rsa), container_machine,
                      MakeProof(client, jti, container_machine, now)),
                  Error::kTicketInvalid,
                  "C3 subject that does not match bridge_host is rejected");
    }

    // C3 的 PoP 必须用 v1 canonical；v2 签名 → CNF_BAD_SIG（域分离，§10.1）。
    {
      const std::string jti = NextJti();
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(c3_claims(jti), rsa), container_machine,
                      MakeBridgeProof(client, jti, now)),
                  Error::kCnfBadSig,
                  "v2 PoP canonical on a C3 container join is CNF_BAD_SIG");
    }

    // machine 必须是容器设备 id（C3.machine = target_machine，§5.1）。
    {
      const std::string jti = NextJti();
      json claims = c3_claims(jti);
      claims["machine"] = kBridgeRendezvous;  // rendezvous 不是容器设备 id
      ExpectError(crossdesk::ticket::Verify(
                      MakeJwt(claims, rsa), kBridgeRendezvous,
                      MakeProof(client, jti, kBridgeRendezvous, now)),
                  Error::kTicketInvalid,
                  "C3 machine that is not a container device id is rejected");
    }

    // 失败（PoP 错误）不消耗 jti：修好签名后同一 C3 票可以重试。
    {
      const std::string jti = NextJti();
      const std::string jwt = MakeJwt(c3_claims(jti), rsa);
      ExpectError(crossdesk::ticket::Verify(
                      jwt, container_machine,
                      MakeProof(client, jti, container_machine, now - 3600)),
                  Error::kCnfStale, "stale C3 PoP is CNF_STALE");
      Expect(crossdesk::ticket::Verify(
                 jwt, container_machine,
                 MakeProof(client, jti, container_machine, now))
                 .ok(),
             "a failed C3 PoP does not consume the jti");
    }
  }

  std::filesystem::remove_all(temp_dir);

  if (g_failures > 0) {
    std::cerr << g_failures << " failure(s) out of " << g_checks << " checks"
              << std::endl;
    return 1;
  }
  std::cout << "ticket_pop_test: " << g_checks << " checks passed" << std::endl;
  return 0;
}
