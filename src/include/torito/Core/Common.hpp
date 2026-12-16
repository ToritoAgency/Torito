#ifndef TORITO_COMMON_HPP
#define TORITO_COMMON_HPP

#include <torito/Export.hpp>
#include <torito/Events.hpp>
#include <torito/Core/PortableWinTypes.hpp>

#include <capstone/capstone.h>
#include <unicorn/unicorn.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <format>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

/**
 * @brief Alias for WCHAR.
 */
using WChar = WCHAR;

/**
 * @brief String of Windows wide characters.
 */
using WString = std::basic_string<WChar>;

#define WTEXT(x) u##x

#endif
