/*
 * @Author: DI JUNKUN
 * @Date: 2025-09-08
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _MAIN_H_
#define _MAIN_H_

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

#include "log/log.h"
#include "server_config.h"
#include "signal_server.h"

int main(int argc, char* argv[]) {
  // Initialize the logger before the rest of the configuration is resolved so
  // a later configuration error is also written to the configured log
  // directory instead of the relative fallback.
  InitLogger(crossdesk::config::LogDirFromEnvironment());

  try {
    auto options = crossdesk::config::OptionsFromEnvironment();
    // The standalone binary keeps accepting the port as its first argument;
    // the command line overrides CROSSDESK_SERVER_PORT.
    if (argc > 1) {
      options.port = crossdesk::config::ParsePort(argv[1]);
    }

    SignalServer s(options);
    s.Run();
  } catch (std::exception& e) {
    std::cerr << "Fatal error: " << e.what() << std::endl;
    try {
      LOG_ERROR("Fatal error: {}", e.what());
    } catch (...) {
      // The logger itself may have failed to initialize its required file.
    }
    return 1;
  } catch (...) {
    std::cerr << "Unknown fatal error occurred" << std::endl;
    try {
      LOG_ERROR("Unknown fatal error occurred");
    } catch (...) {
    }
    return 1;
  }

  return 0;
}

#endif
