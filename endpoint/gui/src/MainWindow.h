#pragma once

#include "endpoint.hpp"

#include <AUI/Platform/AWindow.h>

namespace desktop {
// The console window. `backend` runs one agentproof-endpoint command; UI tests pass a fake.
_<AWindow> mainWindow(Backend backend);
} // namespace desktop
