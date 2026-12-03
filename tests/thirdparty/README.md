# Vendored test dependencies

Standalone tests in this directory must build without the xmake package cache
(the project builds dependencies through xmake, which is unavailable on the
M0 development host). Only what a standalone test needs is vendored here.

## nlohmann/json 3.11.3

- File: `nlohmann/json.hpp` (single header, unmodified upstream release)
- License: MIT, see `nlohmann/LICENSE.MIT`
- Source: nlohmann/json v3.11.3 release single header
  (`https://github.com/nlohmann/json/releases/tag/v3.11.3`)
- Pinned to the same version as `xmake.lua`:
  `add_requires("nlohmann_json 3.11.3", ...)`. The production build keeps using
  the xmake package; this copy only serves standalone tests such as
  `ticket_pop_test.cpp`.

Do not add headers here that the xmake build already provides unless a
standalone test genuinely needs to compile without xmake.
