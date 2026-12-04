#include "signal_negotiation.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "device_db_manager.h"
#include "bridge_rendezvous.h"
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

// bridge-ticket.md §3.6/§4.1：C1/C2 的 v2 PoP canonical。
std::string BridgeCanonical(const std::string& jti, const std::string& machine,
                            const std::string& bridge_sid,
                            const std::string& target_machine, int64_t cnf_ts) {
  return "lattice-pop-bridge-v1\n" + jti + "\n" + machine + "\n" + bridge_sid +
         "\n" + target_machine + "\n" + std::to_string(cnf_ts);
}

std::string SignBridgePop(const Pkey& signer, const std::string& jti,
                          const std::string& machine,
                          const std::string& bridge_sid,
                          const std::string& target_machine, int64_t cnf_ts) {
  return B64UrlEncode(SignEd25519(
      signer, BridgeCanonical(jti, machine, bridge_sid, target_machine, cnf_ts)));
}

}  // namespace

int main() {
  int checks = 0;
  int failures = 0;

  // 默认 ticket-only：清掉外部环境可能带入的票据配置/实验开关。
  unsetenv("ALLOW_PASSWORD_JOIN");
  unsetenv("CROSSDESK_TICKET_PUBKEY_FILE");
  unsetenv("CROSSDESK_TICKET_KID");
  unsetenv("CROSSDESK_TICKET_ISSUER");

  auto expect = [&checks, &failures](bool condition,
                                     const std::string& message) {
    ++checks;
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
        expect(!sent_messages[0].contains("ticket") &&
                   !sent_messages[0].contains("bridge_sid") &&
                   !sent_messages[0].contains("bridge"),
               "legacy direct join forwards no bridge join context");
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

      // ---- bridge 信令接线：C2 注册 → C1 join 校验 → join context 转发 ----
      // 契约：contracts/bridge-ticket.md §3.4 #4/#11/#12、§4.2。
      {
        using crossdesk::bridge::RendezvousRegistry;
        RendezvousRegistry& registry = RendezvousRegistry::Instance();
        const int64_t bridge_now = NowSeconds();
        const std::string rendezvous = "brg-Q6FU0K7znAnQlKfrZZR2ag";
        const std::string unregistered = "brg-1111111111111111111111";
        const std::string bridge_sid =
            "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f";
        const std::string bridge_host = "bh-3e9c1a72b4f08d51";
        const std::string worker_id = "w-1a2b3c4d";
        const std::string target_machine = "456064246";
        const std::string session_sid = "sid-bridge-e2e";

        const auto c2_claims = [&](const std::string& jti_value) {
          return json{{"iss", "https://issuer.test"},
                      {"aud", "crossdesk-bridge-host"},
                      {"sub", std::string("bridge:") + bridge_host},
                      {"sid", session_sid},
                      {"bridge_sid", bridge_sid},
                      {"bridge_host", bridge_host},
                      {"worker_id", worker_id},
                      {"machine", rendezvous},
                      {"target_machine", target_machine},
                      {"jti", jti_value},
                      {"cnf", CnfJwk(session_key)},
                      {"iat", bridge_now - 1},
                      {"nbf", bridge_now - 1},
                      {"exp", bridge_now + 60}};
        };
        const auto register_request = [&](const std::string& jti_value,
                                          int64_t cnf_ts) {
          return json{{"type", "register_bridge_transmission"},
                      {"ticket", MakeTicket(ticket_rsa, c2_claims(jti_value))},
                      {"cnf_sig", SignBridgePop(session_key, jti_value,
                                                rendezvous, bridge_sid,
                                                target_machine, cnf_ts)},
                      {"cnf_ts", cnf_ts}};
        };

        // 未登录连接不能注册（bridge host 必须先在信令上完成设备登录）。
        auto anonymous_connection = std::make_shared<int>(30);
        websocketpp::connection_hdl anonymous_hdl(anonymous_connection);
        sent_messages.clear();
        negotiation.register_bridge_transmission(
            anonymous_hdl, register_request(NextJti(), bridge_now));
        expect(sent_messages.size() == 1 &&
                   !sent_messages[0].value("ok", true) &&
                   sent_messages[0].value("error_code", "") ==
                       "NOT_AUTHENTICATED",
               "unauthenticated connection cannot register a bridge "
               "rendezvous");

        // 缺 ticket → TICKET_REQUIRED。
        sent_messages.clear();
        negotiation.register_bridge_transmission(
            authenticated_hdl,
            {{"type", "register_bridge_transmission"},
             {"cnf_sig", "AAAA"},
             {"cnf_ts", bridge_now}});
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") ==
                       "TICKET_REQUIRED",
               "bridge registration without a ticket is TICKET_REQUIRED");

        // 注册成功：注册表记录 + host→rendezvous 绑定 + §4.2 响应字段。
        sent_messages.clear();
        const std::string c2_jti = NextJti();
        negotiation.register_bridge_transmission(
            authenticated_hdl, register_request(c2_jti, bridge_now));
        expect(sent_messages.size() == 1,
               "bridge registration sends one result");
        if (!sent_messages.empty()) {
          expect(sent_messages[0].value("type", "") ==
                     "register_bridge_transmission_result",
                 "registration response has the §4.2 result type");
          expect(sent_messages[0].value("ok", false),
                 "C2 registration with a valid host ticket succeeds");
          expect(sent_messages[0].value("transmission_id", "") == rendezvous,
                 "registration response returns the rendezvous id");
          expect(sent_messages[0].value("expires_at", int64_t{0}) > bridge_now,
                 "registration response returns a future expires_at");
        }
        expect(registry.Size() == 1,
               "signaling registration lands in the rendezvous registry");
        expect(transmission->GetHostIdOfTransmission(rendezvous) ==
                   offline_host.device_id,
               "bridge host is bound to the rendezvous transmission");
        // 周期 tick 的清理只针对过期/断连，不能清掉仍有效的注册。
        negotiation.TickJoinDeliveries(
            [](websocketpp::connection_hdl) {});
        expect(registry.Size() == 1,
               "periodic tick keeps live bridge registrations");

        // C1 join：验签 + 元组一致 → 绑定 guest 并转发 §3.4 末的 join context。
        const auto c1_claims = [&](const std::string& jti_value,
                                   const std::string& machine,
                                   const std::string& sid_value,
                                   const std::string& target) {
          return json{{"iss", "https://issuer.test"},
                      {"aud", "crossdesk-bridge"},
                      {"sub", "C-controller"},
                      {"sid", sid_value},
                      {"bridge_sid", bridge_sid},
                      {"bridge_host", bridge_host},
                      {"worker_id", worker_id},
                      {"machine", machine},
                      {"target_machine", target},
                      {"jti", jti_value},
                      {"perms", {"view", "input"}},
                      {"transport", "bridge"},
                      {"cnf", CnfJwk(session_key)},
                      {"iat", bridge_now - 1},
                      {"nbf", bridge_now - 1},
                      {"exp", bridge_now + 300}};
        };
        const auto join_request = [&](const std::string& machine,
                                      const std::string& jti_value,
                                      const std::string& sid_value,
                                      const std::string& target) {
          return json{
              {"type", "join_transmission"},
              {"user_id", "C-controller"},
              {"transmission_id", machine},
              {"ticket",
               MakeTicket(ticket_rsa,
                          c1_claims(jti_value, machine, sid_value, target))},
              {"cnf_sig", SignBridgePop(session_key, jti_value, machine,
                                        bridge_sid, target, bridge_now)},
              {"cnf_ts", bridge_now}};
        };

        sent_messages.clear();
        const std::string c1_jti = NextJti();
        negotiation.join_transmission(
            requester_hdl,
            join_request(rendezvous, c1_jti, session_sid, target_machine));
        expect(sent_messages.size() == 1,
               "bridge join sends exactly one forwarded message");
        if (!sent_messages.empty()) {
          const json& forwarded = sent_messages[0];
          expect(forwarded.value("type", "") == "user_join_transmission" &&
                     forwarded.value("status", "") == "success",
                 "C1 join through a registered rendezvous is accepted");
          expect(forwarded.value("bridge", false),
                 "forwarded join context is flagged as bridge");
          expect(forwarded.value("transmission_id", "") == rendezvous,
                 "forwarded context carries the rendezvous id");
          expect(forwarded.value("user_id", "") == "C-controller",
                 "forwarded context carries the joined user id");
          expect(forwarded.value("jti", "") == c1_jti,
                 "forwarded context carries the C1 jti");
          expect(forwarded.value("sub", "") == "C-controller",
                 "forwarded context carries the C1 sub");
          expect(forwarded.value("sid", "") == session_sid,
                 "forwarded context carries the desktop sid");
          expect(forwarded.value("bridge_sid", "") == bridge_sid,
                 "forwarded context carries bridge_sid");
          expect(forwarded.value("bridge_host", "") == bridge_host,
                 "forwarded context carries bridge_host");
          expect(forwarded.value("worker_id", "") == worker_id,
                 "forwarded context carries worker_id");
          expect(forwarded.value("target_machine", "") == target_machine,
                 "forwarded context carries target_machine");
          expect(forwarded.contains("ticket") &&
                     forwarded["ticket"].is_string() &&
                     !forwarded["ticket"].get<std::string>().empty(),
                 "forwarded context carries the raw C1 ticket for bridge "
                 "re-verification");
          expect(forwarded.contains("cnf_sig") &&
                     forwarded.contains("cnf_ts"),
                 "forwarded context carries the PoP evidence");
          expect(forwarded.contains("perms") &&
                     forwarded["perms"].is_array(),
                 "forwarded context carries the frozen perms");
          expect(forwarded.value("exp", int64_t{0}) == bridge_now + 300,
                 "forwarded context carries the C1 exp");
        }
        expect(transmission->IsConnectionInTransmission(requester_hdl,
                                                       rendezvous),
               "C1 join binds the guest to the rendezvous transmission");

        // C1 未注册 → 服务端拒绝（§3.4 #4）。
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl, join_request(unregistered, NextJti(), session_sid,
                                        target_machine));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed" &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C1 for an unregistered rendezvous is rejected");

        // C1 元组不一致（sid / target_machine）→ TICKET_INVALID（§3.4 #11）。
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl,
            join_request(rendezvous, NextJti(), "sid-other", target_machine));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C1 with a mismatched sid is rejected");
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl,
            join_request(rendezvous, NextJti(), session_sid, "999999999"));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C1 with a mismatched target_machine is rejected");

        // ---- hop A（C3 + C4）：服务端把 bridge 行转发给容器 host ----
        // 契约 §5.2/§6.4：C3 是 aud=crossdesk-host、sub=bridge:<bh> 的容器
        // join 票；C4 由容器侧离线校验，server 只转发**已验证**数据（绑定
        // 字段取自已验签的 C3 声明），并原样带上 C4 admission。
        const std::string container = offline_host.device_id;
        const std::string fake_admission =
            "eyJhbGciOiJSUzI1NiJ9."
            "eyJhdWQiOiJsYXR0aWNlLWJyaWRnZS1hZG1pc3Npb24ifQ.c2ln";
        const auto c3_claims = [&](const std::string& jti_value,
                                   const std::string& machine_id) {
          return json{{"iss", "https://issuer.test"},
                      {"aud", "crossdesk-host"},
                      {"sub", std::string("bridge:") + bridge_host},
                      {"sid", session_sid},
                      {"bridge_sid", bridge_sid},
                      {"bridge_host", bridge_host},
                      {"worker_id", worker_id},
                      {"machine", machine_id},
                      {"jti", jti_value},
                      {"perms", {"view", "input"}},
                      {"cnf", CnfJwk(session_key)},
                      {"iat", bridge_now - 1},
                      {"nbf", bridge_now - 1},
                      {"exp", bridge_now + 60}};
        };
        const auto c3_ticket = [&](const std::string& jti_value) {
          return MakeTicket(ticket_rsa, c3_claims(jti_value, container));
        };
        const auto c3_join_request = [&](const std::string& jti_value,
                                         const json& bridge_row) {
          json request = {{"type", "join_transmission"},
                          {"user_id", "C-controller"},
                          {"transmission_id", container},
                          {"ticket", c3_ticket(jti_value)},
                          {"cnf_sig", SignPop(session_key, jti_value, container,
                                              bridge_now)},
                          {"cnf_ts", bridge_now}};
          if (!bridge_row.is_null()) request["bridge"] = bridge_row;
          return request;
        };
        const auto valid_bridge_row = [&](const std::string& admission) {
          return json{{"v", 1},
                      {"admission", admission},
                      {"bridge_sid", bridge_sid},
                      {"bridge_host", bridge_host},
                      {"worker_id", worker_id},
                      {"target_machine", container}};
        };

        // 正向：C3 join 被接受，转发给容器 host 的报文带重建后的 bridge 行、
        // 原 C3 票据与 PoP 证据；绑定字段取自已验签 claims。
        sent_messages.clear();
        const std::string c3_jti = NextJti();
        const std::string c3_raw_ticket = c3_ticket(c3_jti);
        const json c3_request = {
            {"type", "join_transmission"},
            {"user_id", "C-controller"},
            {"transmission_id", container},
            {"ticket", c3_raw_ticket},
            {"cnf_sig",
             SignPop(session_key, c3_jti, container, bridge_now)},
            {"cnf_ts", bridge_now},
            {"bridge", valid_bridge_row(fake_admission)}};
        negotiation.join_transmission(requester_hdl, c3_request);
        expect(sent_messages.size() == 1,
               "C3 hop A join sends exactly one forwarded message");
        if (!sent_messages.empty()) {
          const json& forwarded = sent_messages[0];
          expect(forwarded.value("type", "") == "user_join_transmission" &&
                     forwarded.value("status", "") == "success",
                 "C3 hop A join through the container transmission is accepted");
          expect(forwarded.value("transmission_id", "") == container,
                 "C3 forwarded context keeps the container transmission id");
          expect(forwarded.value("user_id", "") == "C-controller",
                 "C3 forwarded context keeps the guest user id");
          expect(forwarded.contains("bridge") &&
                     forwarded["bridge"].is_object(),
                 "C3 forwarded join carries the hop A bridge row");
          if (forwarded.contains("bridge") &&
              forwarded["bridge"].is_object()) {
            const json& row = forwarded["bridge"];
            expect(row.value("v", 0) == 1,
                   "forwarded bridge row version is 1");
            expect(row.value("admission", "") == fake_admission,
                   "forwarded bridge row relays the C4 admission verbatim");
            expect(row.value("bridge_sid", "") == bridge_sid,
                   "forwarded bridge_sid comes from the verified C3 ticket");
            expect(row.value("bridge_host", "") == bridge_host,
                   "forwarded bridge_host comes from the verified C3 ticket");
            expect(row.value("worker_id", "") == worker_id,
                   "forwarded worker_id comes from the verified C3 ticket");
            expect(row.value("target_machine", "") == container,
                   "forwarded target_machine is the container device id");
            expect(row.size() == 6,
                   "forwarded bridge row only contains whitelisted fields");
          }
          expect(forwarded.value("ticket", "") == c3_raw_ticket,
                 "forwarded context carries the verified raw C3 ticket for "
                 "the container-side C4 sub binding");
          expect(forwarded.contains("cnf_sig") &&
                     forwarded.contains("cnf_ts"),
                 "forwarded context carries the C3 PoP evidence");
        }

        // 注入：bridge 行里客户端额外塞入的键不转发；服务端只重建白名单字段。
        sent_messages.clear();
        json injected_row = valid_bridge_row(fake_admission);
        injected_row["ticket"] = "evil-ticket";
        injected_row["jti"] = "evil-jti";
        injected_row["bridge"] = json{{"v", 1}};
        injected_row["sid"] = "evil-sid";
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), injected_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "success",
               "C3 bridge row extra keys do not reject the join");
        if (!sent_messages.empty() && sent_messages[0].contains("bridge") &&
            sent_messages[0]["bridge"].is_object()) {
          const json& row = sent_messages[0]["bridge"];
          expect(row.size() == 6 && !row.contains("ticket") &&
                     !row.contains("jti") && !row.contains("bridge") &&
                     !row.contains("sid"),
                 "server rebuilds the bridge row and drops injected keys");
        } else {
          expect(false, "injected bridge row is still forwarded as an object");
        }

        // 绑定字段缺失时由服务端用已验签的 C3 声明补齐。
        sent_messages.clear();
        json sparse_row = {{"v", 1}, {"admission", fake_admission}};
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), sparse_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "success",
               "C3 bridge row without binding fields is accepted");
        if (!sent_messages.empty() && sent_messages[0].contains("bridge") &&
            sent_messages[0]["bridge"].is_object()) {
          const json& row = sent_messages[0]["bridge"];
          expect(row.value("bridge_sid", "") == bridge_sid &&
                     row.value("bridge_host", "") == bridge_host &&
                     row.value("worker_id", "") == worker_id &&
                     row.value("target_machine", "") == container,
                 "missing bridge bindings are filled from the verified C3 "
                 "ticket");
        } else {
          expect(false, "sparse bridge row is still forwarded");
        }

        // 缺 admission：行仍转发给容器，由容器侧 fail closed
        // （BRIDGE_ADMISSION_MISSING，§6.3 第 1 步）。
        sent_messages.clear();
        json no_admission_row = valid_bridge_row("");
        no_admission_row.erase("admission");
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), no_admission_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "success",
               "C3 bridge row without admission is still forwarded");
        if (!sent_messages.empty() && sent_messages[0].contains("bridge") &&
            sent_messages[0]["bridge"].is_object()) {
          const json& row = sent_messages[0]["bridge"];
          expect(!row.contains("admission") &&
                     row.value("bridge_sid", "") == bridge_sid,
                 "bridge row without admission is relayed so the container "
                 "rejects BRIDGE_ADMISSION_MISSING");
        } else {
          expect(false, "bridge row without admission is still forwarded");
        }

        // 畸形/与 C3 声明不一致的 bridge 行 → 服务端 fail closed
        // （不能静默降级成无 C4 的 join）。
        sent_messages.clear();
        json mismatched_row = valid_bridge_row(fake_admission);
        mismatched_row["bridge_sid"] =
            "bs-00000000-0000-4000-8000-000000000000";
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), mismatched_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed" &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C3 bridge row with a mismatched bridge_sid is rejected");
        sent_messages.clear();
        mismatched_row = valid_bridge_row(fake_admission);
        mismatched_row["target_machine"] = "999999999";
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), mismatched_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 bridge row with a mismatched target_machine is rejected");
        sent_messages.clear();
        json bad_version_row = valid_bridge_row(fake_admission);
        bad_version_row["v"] = 2;
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), bad_version_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 bridge row with v != 1 is rejected");
        sent_messages.clear();
        json bad_admission_row = valid_bridge_row(fake_admission);
        bad_admission_row["admission"] = 42;
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), bad_admission_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 bridge row with a non-string admission is rejected");
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl,
            c3_join_request(NextJti(),
                            valid_bridge_row(std::string(9000, 'a'))));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 bridge row with an oversized admission is rejected");
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), json("not-an-object")));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 join with a non-object bridge field is rejected");
        sent_messages.clear();
        json oversized_row = valid_bridge_row(fake_admission);
        oversized_row["pad"] = std::string(20000, 'a');
        negotiation.join_transmission(
            requester_hdl, c3_join_request(NextJti(), oversized_row));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "failed",
               "C3 join with an oversized bridge row is rejected");

        // C3 未携带 bridge 行：保持 hop A 之前的 C3 行为（不转发、按直连处理）。
        sent_messages.clear();
        negotiation.join_transmission(requester_hdl,
                                      c3_join_request(NextJti(), nullptr));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "success",
               "C3 join without a bridge row keeps the pre-C4 path");
        expect(!sent_messages[0].contains("bridge") &&
                   !sent_messages[0].contains("ticket"),
               "C3 join without a bridge row forwards no C4 context");

        // 旧直连票（sub=用户）：即使 join 夹带 bridge 行也不转发，报文与以前一致。
        sent_messages.clear();
        const std::string legacy_jti = NextJti();
        negotiation.join_transmission(
            requester_hdl,
            {{"type", "join_transmission"},
             {"user_id", "C-controller"},
             {"transmission_id", container},
             {"ticket", MakeTicket(ticket_rsa, claims_for(legacy_jti))},
             {"cnf_sig",
              SignPop(session_key, legacy_jti, container, now)},
             {"cnf_ts", now},
             {"bridge", valid_bridge_row(fake_admission)}});
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("status", "") == "success",
               "legacy direct ticket with a bridge row still joins");
        expect(!sent_messages[0].contains("bridge") &&
                   !sent_messages[0].contains("ticket"),
               "legacy direct join forwards no bridge/C4 context");

        // C2 注册票不能当 join 票使用（join 路径 fail closed）。
        sent_messages.clear();
        const std::string c2_join_jti = NextJti();
        negotiation.join_transmission(
            requester_hdl,
            {{"type", "join_transmission"},
             {"user_id", "C-controller"},
             {"transmission_id", rendezvous},
             {"ticket", MakeTicket(ticket_rsa, c2_claims(c2_join_jti))},
             {"cnf_sig", SignBridgePop(session_key, c2_join_jti, rendezvous,
                                       bridge_sid, target_machine, bridge_now)},
             {"cnf_ts", bridge_now}});
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C2 registration ticket cannot be used to join");

        // C1 票不能用于注册（register 路径 fail closed）。
        sent_messages.clear();
        const std::string c1_as_c2_jti = NextJti();
        negotiation.register_bridge_transmission(
            authenticated_hdl,
            {{"type", "register_bridge_transmission"},
             {"ticket", MakeTicket(ticket_rsa,
                                   c1_claims(c1_as_c2_jti, rendezvous,
                                             session_sid, target_machine))},
             {"cnf_sig", SignBridgePop(session_key, c1_as_c2_jti, rendezvous,
                                       bridge_sid, target_machine, bridge_now)},
             {"cnf_ts", bridge_now}});
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C1 ticket cannot register a bridge rendezvous");

        // C2 jti 一次性：同一注册票重放 → TICKET_REPLAY。
        sent_messages.clear();
        const json re_register = register_request(NextJti(), bridge_now);
        negotiation.register_bridge_transmission(authenticated_hdl,
                                                 re_register);
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("ok", false),
               "the same host can re-register with a new C2 jti (reconnect)");
        expect(registry.Size() == 1,
               "re-registration keeps a single rendezvous record");
        sent_messages.clear();
        negotiation.register_bridge_transmission(authenticated_hdl,
                                                 re_register);
        expect(sent_messages.size() == 1 &&
                   !sent_messages[0].value("ok", true) &&
                   sent_messages[0].value("error_code", "") == "TICKET_REPLAY",
               "replayed C2 jti is rejected as TICKET_REPLAY");

        // 一人一主：别的 host 不能注册同一 rendezvous。
        auto second_host_connection = std::make_shared<int>(40);
        websocketpp::connection_hdl second_host_hdl(second_host_connection);
        transmission->BindUserToWsHandle("700000001", second_host_hdl);
        transmission->BindHostToTransmission("700000001", "700000001");
        const std::string other_bridge_host = "bh-0123456789abcdef";
        sent_messages.clear();
        const std::string conflict_jti = NextJti();
        json conflict_claims = c2_claims(conflict_jti);
        conflict_claims["bridge_host"] = other_bridge_host;
        conflict_claims["sub"] = std::string("bridge:") + other_bridge_host;
        negotiation.register_bridge_transmission(
            second_host_hdl,
            {{"type", "register_bridge_transmission"},
             {"ticket", MakeTicket(ticket_rsa, conflict_claims)},
             {"cnf_sig", SignBridgePop(session_key, conflict_jti, rendezvous,
                                       bridge_sid, target_machine, bridge_now)},
             {"cnf_ts", bridge_now}});
        expect(sent_messages.size() == 1 &&
                   !sent_messages[0].value("ok", true) &&
                   sent_messages[0].value("error_code", "") ==
                       "BRIDGE_RENDEZVOUS_CONFLICT",
               "another host cannot register the same rendezvous");

        // 非注册者不能注销（防伪造注销抢会话）。
        sent_messages.clear();
        negotiation.unregister_bridge_transmission(
            second_host_hdl,
            {{"type", "unregister_bridge_transmission"},
             {"transmission_id", rendezvous}});
        expect(sent_messages.size() == 1 &&
                   !sent_messages[0].value("ok", true) &&
                   sent_messages[0].value("error_code", "") ==
                       "BRIDGE_SESSION_MISMATCH",
               "a foreign host cannot unregister the rendezvous");
        expect(registry.Size() == 1,
               "a rejected unregister keeps the registration");

        // 注销：注册表、host 绑定与投递状态一起清理；随后 C1 join 被拒。
        sent_messages.clear();
        negotiation.unregister_bridge_transmission(
            authenticated_hdl,
            {{"type", "unregister_bridge_transmission"},
             {"transmission_id", rendezvous}});
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("ok", false),
               "the registering host can unregister the rendezvous");
        expect(registry.Size() == 0,
               "unregister removes the rendezvous registry record");
        expect(transmission->GetHostIdOfTransmission(rendezvous).empty(),
               "unregister releases the rendezvous transmission binding");
        sent_messages.clear();
        negotiation.join_transmission(
            requester_hdl,
            join_request(rendezvous, NextJti(), session_sid, target_machine));
        expect(sent_messages.size() == 1 &&
                   sent_messages[0].value("error_code", "") == "TICKET_INVALID",
               "C1 join after unregister is rejected");

        // 断连清理：host 连接关闭（QueueSessionCleanup 的 ForgetSignalingHandle
        // 钩子）会注销注册并释放 transmission 绑定。
        sent_messages.clear();
        negotiation.register_bridge_transmission(
            authenticated_hdl, register_request(NextJti(), bridge_now));
        expect(registry.Size() == 1,
               "bridge rendezvous is registered again after reconnect");
        negotiation.ForgetSignalingHandle(authenticated_hdl);
        expect(registry.Size() == 0,
               "host disconnect unregisters the rendezvous");
        expect(transmission->GetHostIdOfTransmission(rendezvous).empty(),
               "host disconnect releases the rendezvous transmission");
      }
    }
    unsetenv("CROSSDESK_TICKET_PUBKEY_FILE");
    std::filesystem::remove_all(ticket_dir);

  }

  std::filesystem::remove(db_path);

  if (failures > 0) {
    std::cerr << failures << " failure(s) out of " << checks << " checks"
              << std::endl;
    return 1;
  }
  std::cout << "signal_negotiation_test: " << checks << " checks passed"
            << std::endl;

  return 0;
}
