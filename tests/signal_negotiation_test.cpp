#include "signal_negotiation.h"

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
#include <vector>

#include "device_db_manager.h"
#include "transmission_manager.h"

namespace {

// 端到端票据测试用的最小 OpenSSL 辅助：生成 RS256 票据与 Ed25519 PoP 签名。
using Pkey = std::shared_ptr<EVP_PKEY>;

int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string NextJti() {
  static uint64_t counter = 0;
  return "jti-e2e-" + std::to_string(NowSeconds()) + "-" +
         std::to_string(++counter);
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
  if (!key || EVP_PKEY_get_raw_public_key(key.get(), nullptr, &length) != 1)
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

json CnfJwk(const Pkey& key) {
  return json{{"kty", "OKP"}, {"crv", "Ed25519"},
              {"x", B64UrlEncode(RawPublicKey(key))}};
}

std::string MakeTicket(const Pkey& signer, const json& claims) {
  const json header = {
      {"alg", "RS256"}, {"typ", "JWT"}, {"kid", "ticket-test-kid"}};
  const std::string header_b64 = B64UrlEncode(header.dump());
  const std::string payload_b64 = B64UrlEncode(claims.dump());
  const std::string signing_input = header_b64 + "." + payload_b64;
  return signing_input + "." + B64UrlEncode(SignRsaSha256(signer, signing_input));
}

std::string Canonical(const std::string& jti, const std::string& machine,
                      int64_t cnf_ts) {
  return "lattice-pop-v1\n" + jti + "\n" + machine + "\n" +
         std::to_string(cnf_ts);
}

std::string SignPop(const Pkey& signer, const std::string& jti,
                    const std::string& machine, int64_t cnf_ts) {
  return B64UrlEncode(SignEd25519(signer, Canonical(jti, machine, cnf_ts)));
}

}  // namespace

int main() {
  int failures = 0;

  // 默认 ticket-only：清掉外部环境可能带入的票据配置/实验开关。
  unsetenv("ALLOW_PASSWORD_JOIN");
  unsetenv("CROSSDESK_TICKET_PUBKEY_FILE");
  unsetenv("CROSSDESK_TICKET_KID");
  unsetenv("CROSSDESK_TICKET_ISSUER");

  auto expect = [&failures](bool condition, const std::string& message) {
    if (!condition) {
      std::cerr << "FAIL: " << message << std::endl;
      ++failures;
    }
  };

  const auto db_path =
      std::filesystem::temp_directory_path() /
      ("crossdesk_signal_negotiation_test_" +
       std::to_string(std::chrono::steady_clock::now()
                          .time_since_epoch()
                          .count()) +
       ".db");

  {
    DeviceDBManager db(db_path.string());
    DeviceCredential offline_host = db.AddDevice("", "");
    expect(!offline_host.device_id.empty(), "test host device is registered");
    expect(!offline_host.password.empty(), "test host password is registered");

    auto transmission = std::make_shared<TransmissionManager>();
    auto turn_issuer = std::make_shared<TurnCredentialIssuer>(
        "test-turn-secret", "turn.example.com", 3478, 3600);
    SignalNegotiation negotiation(transmission, &db, turn_issuer);

    std::vector<json> sent_messages;
    auto requester_connection = std::make_shared<int>(1);
    websocketpp::connection_hdl requester_hdl(requester_connection);
    transmission->BindUserToWsHandle("C-controller", requester_hdl);
    negotiation.SetSendMsgCallback(
        [&](websocketpp::connection_hdl, json message) {
          sent_messages.push_back(message);
        });

    json request = {
        {"type", "join_transmission"},
        {"user_id", "C-controller"},
        {"transmission_id", offline_host.device_id + "@" +
                                offline_host.password},
    };

    // 默认 ticket-only：没有 ticket 字段的口令 join 直接拒绝（契约 §5）。
    negotiation.join_transmission(requester_hdl, request);

    expect(sent_messages.size() == 1,
           "password join without a ticket sends one failure response");
    if (!sent_messages.empty()) {
      expect(sent_messages[0].value("type", "") == "user_join_transmission",
             "ticket-required join response has user_join_transmission type");
      expect(sent_messages[0].value("status", "") == "failed",
             "ticket-required join response fails");
      expect(sent_messages[0].value("error_code", "") == "TICKET_REQUIRED",
             "password join is rejected as TICKET_REQUIRED by default");
      expect(sent_messages[0].value("reason", "") == "Remote unavailable",
             "ticket-required join keeps the legacy client reason");
    }

    // ticket 字段类型不合法：不进入凭证工作队列，直接 TICKET_INVALID。
    sent_messages.clear();
    negotiation.join_transmission(
        requester_hdl,
        {{"type", "join_transmission"},
         {"user_id", "C-controller"},
         {"transmission_id", offline_host.device_id},
         {"ticket", 12345}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("error_code", "") == "TICKET_INVALID",
           "malformed ticket field is TICKET_INVALID");

    // 未配置票据公钥时验签失败关闭（fail closed）。
    sent_messages.clear();
    negotiation.join_transmission(
        requester_hdl,
        {{"type", "join_transmission"},
         {"user_id", "C-controller"},
         {"transmission_id", offline_host.device_id},
         {"ticket", "eyJhbGciOiJSUzI1NiJ9.eyJ9.AAAA"},
         {"cnf_sig", "AAAA"},
         {"cnf_ts", 1700000000}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("error_code", "") == "TICKET_INVALID",
           "ticket that cannot be verified is TICKET_INVALID");

    // ALLOW_PASSWORD_JOIN=1 是实验回退开关：恢复旧客户端口令 join 路径。
    sent_messages.clear();
    setenv("ALLOW_PASSWORD_JOIN", "1", 1);
    negotiation.join_transmission(requester_hdl, request);
    unsetenv("ALLOW_PASSWORD_JOIN");
    expect(sent_messages.size() == 1,
           "password join sends one failure response when the experimental switch is on");
    if (!sent_messages.empty()) {
      expect(sent_messages[0].value("status", "") == "failed",
             "offline host password join fails");
      expect(sent_messages[0].value("error_code", "") == "REMOTE_UNAVAILABLE",
             "password join reaches device authentication when the switch is on");
      expect(sent_messages[0].value("reason", "") == "Remote unavailable",
             "offline host join reports remote unavailable");
    }

    sent_messages.clear();
    auto attacker_connection = std::make_shared<int>(2);
    websocketpp::connection_hdl attacker_hdl(attacker_connection);
    json login_with_wrong_password = {
        {"type", "login"},
        {"user_id", offline_host.device_id + "@attacker-password"},
    };

    negotiation.login_user(attacker_hdl, login_with_wrong_password);

    expect(sent_messages.size() == 1,
           "wrong device password login sends one response");
    if (!sent_messages.empty()) {
      expect(sent_messages[0].value("type", "") == "login",
             "wrong device password login response has login type");
      expect(sent_messages[0].value("status", "") == "fail",
             "wrong device password login fails");
      expect(sent_messages[0].value("reason", "") == "Authentication failed",
             "wrong device password login reports a generic reason");
    }
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "wrong device password login does not replace original password");
    expect(db.VerifyDevice(offline_host.device_id, "attacker-password") != 0,
           "wrong device password is not accepted after failed login");

    sent_messages.clear();
    negotiation.change_password(
        attacker_hdl,
        {{"type", "change_password"}, {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("reason", "") ==
                   "Missing or invalid request ID",
           "password change requires a request id");

    sent_messages.clear();
    negotiation.change_password(
        attacker_hdl,
        {{"type", "change_password"},
         {"request_id", "unauthenticated"},
         {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("reason", "") == "Not authenticated",
           "unauthenticated connection cannot change a device password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "unauthenticated password change leaves the password unchanged");

    sent_messages.clear();
    auto controller_connection = std::make_shared<int>(5);
    websocketpp::connection_hdl controller_hdl(controller_connection);
    transmission->BindUserToWsHandle("C-controller", controller_hdl);
    negotiation.change_password(
        controller_hdl,
        {{"type", "change_password"},
         {"request_id", "controller"},
         {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "temporary controller identity cannot change a device password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "controller password change leaves the device password unchanged");

    sent_messages.clear();
    auto authenticated_connection = std::make_shared<int>(3);
    websocketpp::connection_hdl authenticated_hdl(authenticated_connection);
    json valid_login = {
        {"type", "login"},
        {"user_id", offline_host.device_id + "@" + offline_host.password},
    };
    negotiation.login_user(authenticated_hdl, valid_login);

    expect(sent_messages.size() == 1,
           "successful login sends one response");
    if (!sent_messages.empty()) {
      const json& response = sent_messages[0];
      expect(response.value("status", "") == "success",
             "valid device password login succeeds");
      expect(response.contains("turn") && response["turn"].is_object(),
             "successful login includes dynamic TURN credentials");
      if (response.contains("turn") && response["turn"].is_object()) {
        const json& turn = response["turn"];
        expect(turn.value("host", "") == "turn.example.com",
               "TURN response includes configured public host");
        expect(turn.value("port", 0) == 3478,
               "TURN response includes configured port");
        const std::string username = turn.value("username", "");
        expect(username.size() > offline_host.device_id.size() + 1 &&
                   username.substr(username.size() -
                                   offline_host.device_id.size() - 1) ==
                       ":" + offline_host.device_id,
               "TURN username is scoped to the authenticated device");
        expect(!turn.value("password", "").empty(),
               "TURN response includes a temporary password");
      }
    }

    sent_messages.clear();
    negotiation.turn_credentials(authenticated_hdl,
                                 {{"type", "turn_credentials"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success" &&
               sent_messages[0].contains("turn"),
           "authenticated client can explicitly refresh TURN credentials");

    sent_messages.clear();
    negotiation.change_password(
        authenticated_hdl,
        {{"type", "change_password"},
         {"request_id", "malformed"},
         {"new_password", "short"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "authenticated client cannot set a malformed password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "malformed password change leaves the password unchanged");

    sent_messages.clear();
    const std::string new_password = "654321";
    negotiation.change_password(
        authenticated_hdl,
        {{"type", "change_password"},
         {"request_id", "successful"},
         {"new_password", new_password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("type", "") == "change_password" &&
               sent_messages[0].value("status", "") == "success" &&
               sent_messages[0].value("request_id", "") == "successful" &&
               sent_messages[0].value("user_id", "") == offline_host.device_id,
           "authenticated device can change its own password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) != 0,
           "old password is rejected after a successful password change");
    expect(db.VerifyDevice(offline_host.device_id, new_password) == 0,
           "new password is accepted after a successful password change");

    sent_messages.clear();
    auto relogin_connection = std::make_shared<int>(4);
    websocketpp::connection_hdl relogin_hdl(relogin_connection);
    negotiation.login_user(
        relogin_hdl,
        {{"type", "login"},
         {"user_id", offline_host.device_id + "@" + new_password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "device can log in again with its changed password");

    // ---- 端到端：ticket + PoP 成功路径与错误码（契约 §5）----
    // 测试进程内自生成 RSA-2048（票据签名）与 Ed25519（会话 PoP）密钥，
    // 公钥写临时文件后通过 CROSSDESK_TICKET_PUBKEY_FILE 交给 verifier。
    const auto ticket_dir =
        std::filesystem::temp_directory_path() /
        ("crossdesk_signal_negotiation_tickets_" +
         std::to_string(std::chrono::steady_clock::now()
                            .time_since_epoch()
                            .count()));
    std::filesystem::create_directories(ticket_dir);
    const Pkey ticket_rsa = MakeRsaKey();
    const Pkey session_key = MakeEd25519Key();
    expect(ticket_rsa != nullptr && session_key != nullptr,
           "test ticket RSA and Ed25519 keys are generated");
    if (ticket_rsa && session_key) {
      const auto ticket_pubkey = ticket_dir / "ticket_pub.pem";
      expect(WritePublicKeyPem(ticket_rsa, ticket_pubkey),
             "test ticket public key is written");
      setenv("CROSSDESK_TICKET_PUBKEY_FILE", ticket_pubkey.string().c_str(), 1);

      // host 在前面的设备登录中已绑定到 transmission 且 handle 仍存活。
      const int64_t now = NowSeconds();
      const auto claims_for = [&](const std::string& jti_value) {
        return json{{"iss", "https://issuer.test"},
                    {"aud", "crossdesk-host"},
                    {"sub", "user-123"},
                    {"machine", offline_host.device_id},
                    {"jti", jti_value},
                    {"sid", "sid-e2e"},
                    {"perms", json::array({"view", "input"})},
                    {"cnf", CnfJwk(session_key)},
                    {"iat", now - 1},
                    {"nbf", now - 1},
                    {"exp", now + 300}};
      };
      const auto join_request = [&](const std::string& token,
                                    const std::string& jti_value,
                                    int64_t cnf_ts) {
        return json{{"type", "join_transmission"},
                    {"user_id", "C-controller"},
                    {"transmission_id", offline_host.device_id},
                    {"ticket", token},
                    {"cnf_sig", SignPop(session_key, jti_value,
                                        offline_host.device_id, cnf_ts)},
                    {"cnf_ts", cnf_ts}};
      };

      const std::string jti = NextJti();
      const std::string ticket = MakeTicket(ticket_rsa, claims_for(jti));
      sent_messages.clear();
      negotiation.join_transmission(requester_hdl, join_request(ticket, jti, now));
      expect(sent_messages.size() == 1, "ticket join sends one join message");
      if (!sent_messages.empty()) {
        expect(sent_messages[0].value("type", "") == "user_join_transmission",
               "ticket join message has user_join_transmission type");
        expect(sent_messages[0].value("status", "") == "success",
               "ticket + PoP join is accepted");
        expect(sent_messages[0].value("user_id", "") == "C-controller",
               "ticket join binds the authenticated guest");
      }

      // 同一票据重复 join → jti 去重（进程内）。
      sent_messages.clear();
      negotiation.join_transmission(requester_hdl, join_request(ticket, jti, now));
      expect(sent_messages.size() == 1 &&
                 sent_messages[0].value("error_code", "") == "TICKET_REPLAY",
             "replayed ticket is rejected as TICKET_REPLAY");

      // 新票据，但 cnf_sig 覆盖的 machine 不同 → CNF_BAD_SIG。
      const std::string bad_jti = NextJti();
      const std::string bad_ticket =
          MakeTicket(ticket_rsa, claims_for(bad_jti));
      sent_messages.clear();
      negotiation.join_transmission(
          requester_hdl,
          {{"type", "join_transmission"},
           {"user_id", "C-controller"},
           {"transmission_id", offline_host.device_id},
           {"ticket", bad_ticket},
           {"cnf_sig", SignPop(session_key, bad_jti, "999999999", now)},
           {"cnf_ts", now}});
      expect(sent_messages.size() == 1 &&
                 sent_messages[0].value("error_code", "") == "CNF_BAD_SIG",
             "PoP signature over the wrong machine is CNF_BAD_SIG");

      // cnf_ts 过期 → CNF_STALE；失败的 PoP 不消耗 jti。
      sent_messages.clear();
      negotiation.join_transmission(
          requester_hdl, join_request(bad_ticket, bad_jti, now - 3600));
      expect(sent_messages.size() == 1 &&
                 sent_messages[0].value("error_code", "") == "CNF_STALE",
             "stale cnf_ts is rejected as CNF_STALE");
    }
    unsetenv("CROSSDESK_TICKET_PUBKEY_FILE");
    std::filesystem::remove_all(ticket_dir);

  }

  std::filesystem::remove(db_path);

  if (failures > 0) {
    std::cerr << failures << " failure(s)" << std::endl;
    return 1;
  }

  return 0;
}
