#include "MainWindow.h"

#include <AUI/Platform/ARenderingContextOptions.h>
#include <AUI/Platform/Entry.h>

#if AUI_DEBUG && __has_include(<AUI/Remote/ARemoteDebug.h>)
#include <AUI/Remote/ARemoteDebug.h>
#define AGENTPROOF_REMOTE_DEBUG 1
#endif

AUI_ENTRY {
#if AGENTPROOF_REMOTE_DEBUG
    // Development builds only: lets aui-remote inspect and drive the window over a pinned loopback connection.
    auto remote = ARemoteDebug::start(ARemoteDebug::Options::fromEnvironment());
#endif
    desktop::mainWindow(desktop::invoke)->show();
    return 0;
}
