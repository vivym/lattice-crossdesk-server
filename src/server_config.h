// CrossDesk server runtime configuration.
//
// Environment variables take precedence over built-in defaults, and every
// default matches previous releases so existing deployments keep working
// without configuration changes:
//
//   CROSSDESK_DATA_DIR        data root; certs/ and db/ live below it
//                             (default /var/lib/crossdesk)
//   CROSSDESK_LOG_DIR         application log directory
//                             (default /var/log/crossdesk)
//   CROSSDESK_TLS_SERVER_NAME certificate name used to derive the default
//                             certificate and key file names
//                             (default api.crossdesk.cn)
//   CROSSDESK_TLS_CERT        certificate chain path (PEM)
//   CROSSDESK_TLS_KEY         private key path (PEM)
//   CROSSDESK_SERVER_PORT     WSS/HTTPS listening port (default 9090)
//
// An empty value is treated as unset so Compose can forward optional
// variables. The standalone binary still accepts the port as its first
// argument; the command line wins over CROSSDESK_SERVER_PORT.
#ifndef CROSSDESK_SERVER_CONFIG_H_
#define CROSSDESK_SERVER_CONFIG_H_

#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string>

namespace crossdesk {
namespace config {

constexpr uint16_t kDefaultPort = 9090;
constexpr const char* kDefaultDataDir = "/var/lib/crossdesk";
constexpr const char* kDefaultLogDir = "/var/log/crossdesk";
constexpr const char* kDefaultTlsServerName = "api.crossdesk.cn";

// Reads an environment variable; unset and empty both return an empty string.
inline std::string ReadEnv(const char* name) {
  const char* value = std::getenv(name);
  return value ? std::string(value) : std::string();
}

inline std::string EnvOrDefault(const char* name, const std::string& fallback) {
  std::string value = ReadEnv(name);
  return value.empty() ? fallback : value;
}

// Removes trailing separators while keeping the root directory intact, so
// "/srv/crossdesk/" and "/" behave as expected when joined with child paths.
inline std::string NormalizeDirectory(const std::string& value) {
  std::string result = value;
  while (result.size() > 1 && result.back() == '/') {
    result.pop_back();
  }
  return result;
}

inline std::string JoinPath(const std::string& base, const std::string& child) {
  if (base.empty()) {
    throw std::invalid_argument("Path base must not be empty");
  }
  if (base.back() == '/') {
    return base + child;
  }
  return base + "/" + child;
}

// Parses a strictly numeric listening port in the range 1-65535.
inline uint16_t ParsePort(const std::string& port) {
  if (port.empty() || port.size() > 5) {
    throw std::invalid_argument("Invalid port: " + port);
  }
  unsigned value = 0;
  for (const char digit : port) {
    if (digit < '0' || digit > '9') {
      throw std::invalid_argument("Invalid port: " + port);
    }
    value = value * 10 + static_cast<unsigned>(digit - '0');
  }
  if (value < 1 || value > 65535) {
    throw std::out_of_range("Port must be an integer in range 1-65535: " +
                            port);
  }
  return static_cast<uint16_t>(value);
}

// The certificate name is embedded in default file paths, so reject values
// that could escape the certificate directory.
inline std::string ValidateTlsServerName(const std::string& name) {
  if (name.empty() || name == "." || name == ".." ||
      name.find('/') != std::string::npos ||
      name.find('\\') != std::string::npos) {
    throw std::invalid_argument("Invalid CROSSDESK_TLS_SERVER_NAME: " + name);
  }
  return name;
}

// Resolved server configuration. Certificates and the SQLite database live
// under data_dir unless CROSSDESK_TLS_CERT / CROSSDESK_TLS_KEY override them.
struct Options {
  uint16_t port = kDefaultPort;
  std::string data_dir = kDefaultDataDir;
  std::string log_dir = kDefaultLogDir;
  std::string certs_dir;
  std::string db_path;
  std::string tls_server_name = kDefaultTlsServerName;
  std::string tls_cert;
  std::string tls_key;
};

inline std::string DataDirFromEnvironment() {
  return NormalizeDirectory(
      EnvOrDefault("CROSSDESK_DATA_DIR", kDefaultDataDir));
}

inline std::string LogDirFromEnvironment() {
  return NormalizeDirectory(EnvOrDefault("CROSSDESK_LOG_DIR", kDefaultLogDir));
}

inline std::string TlsServerNameFromEnvironment() {
  return ValidateTlsServerName(
      EnvOrDefault("CROSSDESK_TLS_SERVER_NAME", kDefaultTlsServerName));
}

inline uint16_t PortFromEnvironment() {
  const std::string raw = ReadEnv("CROSSDESK_SERVER_PORT");
  if (raw.empty()) {
    return kDefaultPort;
  }
  try {
    return ParsePort(raw);
  } catch (const std::exception&) {
    throw std::invalid_argument("Invalid CROSSDESK_SERVER_PORT: " + raw);
  }
}

inline Options OptionsFromEnvironment() {
  Options options;
  options.port = PortFromEnvironment();
  options.data_dir = DataDirFromEnvironment();
  options.log_dir = LogDirFromEnvironment();
  options.tls_server_name = TlsServerNameFromEnvironment();
  options.certs_dir = JoinPath(options.data_dir, "certs");
  options.db_path = JoinPath(JoinPath(options.data_dir, "db"),
                             "crossdesk-server.db");
  // Certificate file names keep the historical <name>_bundle.crt / <name>.key
  // convention; explicit paths take precedence when provided.
  options.tls_cert =
      EnvOrDefault("CROSSDESK_TLS_CERT", JoinPath(options.certs_dir,
                                                  options.tls_server_name +
                                                      "_bundle.crt"));
  options.tls_key = EnvOrDefault(
      "CROSSDESK_TLS_KEY",
      JoinPath(options.certs_dir, options.tls_server_name + ".key"));
  return options;
}

}  // namespace config
}  // namespace crossdesk

#endif  // CROSSDESK_SERVER_CONFIG_H_
