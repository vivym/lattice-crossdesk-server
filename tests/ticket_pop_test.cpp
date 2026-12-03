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
#include "ticket_verifier.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>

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

  std::filesystem::remove_all(temp_dir);

  if (g_failures > 0) {
    std::cerr << g_failures << " failure(s) out of " << g_checks << " checks"
              << std::endl;
    return 1;
  }
  std::cout << "ticket_pop_test: " << g_checks << " checks passed" << std::endl;
  return 0;
}
