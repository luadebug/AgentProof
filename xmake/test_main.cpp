// The entry point aui_enable_tests (third_party/aui/cmake/aui.build.cmake) generates for an AUI `Tests` executable.
#include <gmock/gmock.h>

int main(int argc, char** argv) {
#ifdef __linux
#ifdef AUI_CATCH_UNHANDLED
    extern void aui_init_signal_handler();
    aui_init_signal_handler();
#endif
#endif
    // InitGoogleMock also initializes GoogleTest.
    testing::InitGoogleMock(&argc, argv);
    return RUN_ALL_TESTS();
}
