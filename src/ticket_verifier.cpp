#include "ticket_verifier.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <unordered_set>

#include <nlohmann/json.hpp>
#include <sqlite3.h>

namespace crossdesk::ticket {

namespace {

using json = nlohmann::json;

constexpr int kClockSkewSeconds = 60;

std::string Base64UrlDecode(const std::string& in) {
  std::string s = in;
  for (char& c : s) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (s.size() % 4 != 0) s.push_back('=');
  std::string out;
  out.resize(s.size());
  int len = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                            reinterpret_cast<const unsigned char*>(s.data()),
                            static_cast<int>(s.size()));
  if (len < 0) return {};
  // 去掉 padding 对应的字节
  size_t pad = 0;
  for (auto it = s.rbegin(); it != s.rend() && *it == '='; ++it) ++pad;
  out.resize(static_cast<size_t>(len) - pad);
  return out;
}

std::string Env(const char* name, const char* fallback = "") {
  const char* value = std::getenv(name);
  return value && *value ? value : fallback;
}

// 进程级缓存：公钥只加载一次（按路径）。
EVP_PKEY* LoadPublicKey(std::string* reason) {
  static std::mutex mutex;
  static std::string cached_path;
  static EVP_PKEY* cached_key = nullptr;
  std::lock_guard<std::mutex> lock(mutex);

  const std::string path = Env("CROSSDESK_TICKET_PUBKEY_FILE");
  if (path.empty()) {
    if (reason) *reason = "CROSSDESK_TICKET_PUBKEY_FILE not set";
    return nullptr;
  }
  if (cached_key && cached_path == path) return cached_key;

  BIO* bio = BIO_new_file(path.c_str(), "r");
  if (!bio) {
    if (reason) *reason = "cannot open public key: " + path;
    return nullptr;
  }
  EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!key) {
    if (reason) *reason = "invalid public key: " + path;
    return nullptr;
  }
  if (cached_key) EVP_PKEY_free(cached_key);
  cached_key = key;
  cached_path = path;
  return cached_key;
}

// 进程内兜底（DB 打开失败时使用）
bool CheckReplayMemory(const std::string& jti, std::string* reason) {
  static std::mutex mutex;
  static std::unordered_set<std::string> seen;
  std::lock_guard<std::mutex> lock(mutex);
  if (seen.size() > 200000) seen.clear();
  if (!seen.insert(jti).second) {
    if (reason) *reason = "ticket replay";
    return false;
  }
  return true;
}

// 持久化去重：used_tickets(jti PRIMARY KEY, expires_at)。
sqlite3* TicketDb() {
  static std::mutex mutex;
  static sqlite3* db = nullptr;
  static bool initialized = false;
  std::lock_guard<std::mutex> lock(mutex);
  if (!initialized) {
    initialized = true;
    const char* configured = std::getenv("CROSSDESK_TICKET_JTI_DB");
    const std::string path =
        configured && *configured ? configured : "/var/lib/crossdesk/ticket_jti.sqlite3";
    if (sqlite3_open_v2(path.c_str(), &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                            SQLITE_OPEN_FULLMUTEX,
                        nullptr) == SQLITE_OK) {
      sqlite3_exec(db,
                   "CREATE TABLE IF NOT EXISTS used_tickets("
                   "jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)",
                   nullptr, nullptr, nullptr);
      sqlite3_exec(db,
                   "CREATE INDEX IF NOT EXISTS idx_used_tickets_exp "
                   "ON used_tickets(expires_at)",
                   nullptr, nullptr, nullptr);
    } else {
      if (db) {
        sqlite3_close(db);
        db = nullptr;
      }
    }
  }
  return db;
}

bool CheckReplay(const std::string& jti, int64_t expires_at,
                 std::string* reason) {
  if (jti.empty()) {
    if (reason) *reason = "missing jti";
    return false;
  }
  sqlite3* db = TicketDb();
  if (!db) return CheckReplayMemory(jti, reason);

  static std::mutex mutex;
  std::lock_guard<std::mutex> lock(mutex);
  sqlite3_stmt* statement = nullptr;
  if (sqlite3_prepare_v2(
          db, "INSERT OR IGNORE INTO used_tickets(jti, expires_at) VALUES(?,?)",
          -1, &statement, nullptr) != SQLITE_OK) {
    return CheckReplayMemory(jti, reason);
  }
  sqlite3_bind_text(statement, 1, jti.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(statement, 2, expires_at);
  const int step = sqlite3_step(statement);
  const int changes = sqlite3_changes(db);
  sqlite3_finalize(statement);

  if (step == SQLITE_DONE && changes == 1) {
    static std::atomic<int> inserts{0};
    if ((++inserts % 200) == 0) {
      sqlite3_exec(db,
                   "DELETE FROM used_tickets WHERE expires_at < "
                   "strftime('%s','now') - 3600",
                   nullptr, nullptr, nullptr);
    }
    return true;
  }
  if (reason) *reason = "ticket replay";
  return false;
}

}  // namespace

bool LooksLikeTicket(const std::string& credential) {
  return credential.rfind("eyJ", 0) == 0 &&
         credential.find('.') != std::string::npos;
}

bool Verify(const std::string& token, const std::string& machine,
            std::string* reason) {
  const auto dot1 = token.find('.');
  const auto dot2 = token.find('.', dot1 + 1);
  if (dot1 == std::string::npos || dot2 == std::string::npos) {
    if (reason) *reason = "malformed token";
    return false;
  }
  const std::string header_b64 = token.substr(0, dot1);
  const std::string payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
  const std::string signature = Base64UrlDecode(token.substr(dot2 + 1));

  json header;
  try {
    header = json::parse(Base64UrlDecode(header_b64));
  } catch (...) {
    if (reason) *reason = "bad header json";
    return false;
  }
  if (header.value("alg", "") != "RS256") {
    if (reason) *reason = "unsupported alg";
    return false;
  }

  EVP_PKEY* key = LoadPublicKey(reason);
  if (!key) return false;

  // 签名输入 = header.payload
  const std::string signing_input = token.substr(0, dot2);
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = false;
  if (ctx && EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) == 1) {
    ok = EVP_DigestVerify(
             ctx, reinterpret_cast<const unsigned char*>(signature.data()),
             signature.size(),
             reinterpret_cast<const unsigned char*>(signing_input.data()),
             signing_input.size()) == 1;
  }
  if (ctx) EVP_MD_CTX_free(ctx);
  if (!ok) {
    if (reason) *reason = "bad signature";
    return false;
  }

  json payload;
  try {
    payload = json::parse(Base64UrlDecode(payload_b64));
  } catch (...) {
    if (reason) *reason = "bad payload json";
    return false;
  }

  const std::string expected_aud = Env("CROSSDESK_TICKET_AUD", "crossdesk-host");
  if (payload.value("aud", "") != expected_aud) {
    if (reason) *reason = "unexpected aud";
    return false;
  }
  const std::string expected_iss = Env("CROSSDESK_TICKET_ISSUER");
  if (!expected_iss.empty() && payload.value("iss", "") != expected_iss) {
    if (reason) *reason = "unexpected iss";
    return false;
  }
  if (payload.value("machine", "") != machine) {
    if (reason) *reason = "machine mismatch";
    return false;
  }

  const auto now = std::chrono::system_clock::to_time_t(
      std::chrono::system_clock::now());
  const auto exp = payload.value("exp", int64_t{0});
  const auto nbf = payload.value("nbf", int64_t{0});
  if (now > exp + kClockSkewSeconds) {
    if (reason) *reason = "ticket expired";
    return false;
  }
  if (now + kClockSkewSeconds < nbf) {
    if (reason) *reason = "ticket not yet valid";
    return false;
  }

  return CheckReplay(payload.value("jti", ""), exp, reason);
}

}  // namespace crossdesk::ticket
