// Unit tests for src/server_config.h; no external dependencies so the test
// runs in the same xmake environment as the server build.
#include "server_config.h"

#include <cstdlib>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

constexpr const char* kEnvironmentVariables[] = {
    "CROSSDESK_DATA_DIR",     "CROSSDESK_LOG_DIR",
    "CROSSDESK_TLS_SERVER_NAME", "CROSSDESK_TLS_CERT",
    "CROSSDESK_TLS_KEY",      "CROSSDESK_SERVER_PORT",
};

void ClearEnvironment() {
  for (const char* name : kEnvironmentVariables) {
    unsetenv(name);
  }
}

void SetEnvironment(const char* name, const char* value) {
  if (setenv(name, value, 1) != 0) {
    throw std::runtime_error(std::string("setenv failed for ") + name);
  }
}

std::string Describe(const crossdesk::config::Options& options) {
  return "port=" + std::to_string(options.port) +
         " data=" + options.data_dir + " log=" + options.log_dir +
         " cert=" + options.tls_cert + " key=" + options.tls_key;
}

}  // namespace

int main() {
  using crossdesk::config::Options;
  using crossdesk::config::OptionsFromEnvironment;

  int failures = 0;
  auto expect = [&failures](bool condition, const std::string& message) {
    if (!condition) {
      std::cerr << "FAIL: " << message << std::endl;
      ++failures;
    }
  };
  auto expect_invalid = [&failures](const std::function<void()>& call,
                                    const std::string& message) {
    try {
      call();
      std::cerr << "FAIL: " << message << " (no exception)" << std::endl;
      ++failures;
    } catch (const std::invalid_argument&) {
    } catch (const std::exception& error) {
      std::cerr << "FAIL: " << message << " (wrong exception: " << error.what()
                << ")" << std::endl;
      ++failures;
    }
  };

  ClearEnvironment();

  // Defaults must match the paths hardcoded by previous releases.
  {
    const Options options = OptionsFromEnvironment();
    expect(options.port == 9090, "default port is 9090");
    expect(options.data_dir == "/var/lib/crossdesk",
           "default data dir is /var/lib/crossdesk");
    expect(options.log_dir == "/var/log/crossdesk",
           "default log dir is /var/log/crossdesk");
    expect(options.certs_dir == "/var/lib/crossdesk/certs",
           "default certs dir is below the data dir");
    expect(options.db_path == "/var/lib/crossdesk/db/crossdesk-server.db",
           "default database is below the data dir");
    expect(options.tls_server_name == "api.crossdesk.cn",
           "default TLS server name is api.crossdesk.cn");
    expect(options.tls_cert ==
               "/var/lib/crossdesk/certs/api.crossdesk.cn_bundle.crt",
           "default certificate path uses the server name");
    expect(options.tls_key == "/var/lib/crossdesk/certs/api.crossdesk.cn.key",
           "default key path uses the server name");
  }

  // Data and log directories are configurable and trailing separators are
  // removed so derived paths stay canonical.
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_DATA_DIR", "/srv/crossdesk-data/");
    SetEnvironment("CROSSDESK_LOG_DIR", "/var/log/crossdesk-test/");
    const Options options = OptionsFromEnvironment();
    expect(options.data_dir == "/srv/crossdesk-data",
           "data dir keeps no trailing separator");
    expect(options.certs_dir == "/srv/crossdesk-data/certs",
           "certs dir follows CROSSDESK_DATA_DIR");
    expect(options.db_path == "/srv/crossdesk-data/db/crossdesk-server.db",
           "database path follows CROSSDESK_DATA_DIR");
    expect(options.tls_cert ==
               "/srv/crossdesk-data/certs/api.crossdesk.cn_bundle.crt",
           "derived certificate path follows CROSSDESK_DATA_DIR");
    expect(options.log_dir == "/var/log/crossdesk-test",
           "log dir follows CROSSDESK_LOG_DIR");
  }

  // The TLS server name drives the default certificate file names.
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_DATA_DIR", "/srv/data");
    SetEnvironment("CROSSDESK_TLS_SERVER_NAME", "signal.example.com");
    const Options options = OptionsFromEnvironment();
    expect(options.tls_server_name == "signal.example.com",
           "TLS server name is read from the environment");
    expect(options.tls_cert == "/srv/data/certs/signal.example.com_bundle.crt",
           "certificate name follows CROSSDESK_TLS_SERVER_NAME");
    expect(options.tls_key == "/srv/data/certs/signal.example.com.key",
           "key name follows CROSSDESK_TLS_SERVER_NAME");
  }

  // Explicit certificate paths win over the derived defaults.
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_TLS_CERT", "/etc/ssl/my-chain.pem");
    SetEnvironment("CROSSDESK_TLS_KEY", "/etc/ssl/my-key.pem");
    const Options options = OptionsFromEnvironment();
    expect(options.tls_cert == "/etc/ssl/my-chain.pem",
           "CROSSDESK_TLS_CERT overrides the default path");
    expect(options.tls_key == "/etc/ssl/my-key.pem",
           "CROSSDESK_TLS_KEY overrides the default path");
    expect(options.tls_server_name == "api.crossdesk.cn",
           "explicit paths do not change the TLS server name");
  }

  // Port precedence and validation.
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_SERVER_PORT", "19099");
    expect(OptionsFromEnvironment().port == 19099,
           "CROSSDESK_SERVER_PORT sets the listening port");
    expect(crossdesk::config::ParsePort("9090") == 9090,
           "the command line port parser accepts a valid port");
  }
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_SERVER_PORT", "");
    expect(OptionsFromEnvironment().port == 9090,
           "an empty CROSSDESK_SERVER_PORT keeps the default port");
  }
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_SERVER_PORT", "abc");
    expect_invalid([] { OptionsFromEnvironment(); },
                   "non-numeric CROSSDESK_SERVER_PORT is rejected");
    SetEnvironment("CROSSDESK_SERVER_PORT", "0");
    expect_invalid([] { OptionsFromEnvironment(); },
                   "zero CROSSDESK_SERVER_PORT is rejected");
    SetEnvironment("CROSSDESK_SERVER_PORT", "65536");
    expect_invalid([] { OptionsFromEnvironment(); },
                   "out-of-range CROSSDESK_SERVER_PORT is rejected");
    SetEnvironment("CROSSDESK_SERVER_PORT", "9090x");
    expect_invalid([] { OptionsFromEnvironment(); },
                   "suffixed CROSSDESK_SERVER_PORT is rejected");
  }
  {
    ClearEnvironment();
    expect(crossdesk::config::ParsePort("65535") == 65535,
           "port 65535 is accepted");
    expect_invalid([] { crossdesk::config::ParsePort("abc"); },
                   "ParsePort rejects non-numeric text");
    expect_invalid([] { crossdesk::config::ParsePort("-1"); },
                   "ParsePort rejects negative ports");
    expect_invalid([] { crossdesk::config::ParsePort(" 9090"); },
                   "ParsePort rejects padded ports");
  }

  // Invalid certificate names must not escape the certificate directory.
  {
    ClearEnvironment();
    expect_invalid(
        [] { crossdesk::config::ValidateTlsServerName("../etc/passwd"); },
        "TLS server name with .. is rejected");
    expect_invalid([] { crossdesk::config::ValidateTlsServerName("a/b"); },
                   "TLS server name with a separator is rejected");
    expect_invalid([] { crossdesk::config::ValidateTlsServerName(""); },
                   "empty TLS server name is rejected");
    SetEnvironment("CROSSDESK_TLS_SERVER_NAME", "a/b");
    expect_invalid([] { OptionsFromEnvironment(); },
                   "invalid CROSSDESK_TLS_SERVER_NAME is rejected");
  }

  // Synthetic full config description keeps failure output actionable.
  {
    ClearEnvironment();
    SetEnvironment("CROSSDESK_DATA_DIR", "/srv/crossdesk");
    SetEnvironment("CROSSDESK_LOG_DIR", "/srv/log");
    SetEnvironment("CROSSDESK_TLS_SERVER_NAME", "api.example.com");
    SetEnvironment("CROSSDESK_SERVER_PORT", "9099");
    std::cout << "resolved config: " << Describe(OptionsFromEnvironment())
              << std::endl;
  }

  if (failures != 0) {
    std::cerr << failures << " check(s) failed" << std::endl;
    return 1;
  }
  std::cout << "server_config_test: all checks passed" << std::endl;
  return 0;
}
