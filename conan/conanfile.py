from conan import ConanFile


class AgentProofBinaries(ConanFile):
    """AUI dependencies that conda-forge does not package, as prebuilt Conan Center binaries.

    `pixi run deps` installs them with --build=never against the pinned revisions in conan.lock, so a
    missing binary fails the install instead of compiling it. PkgConfigDeps writes the .pc files that
    xmake.lua reads from build/xmake/conan.
    """

    settings = "os", "arch", "compiler", "build_type"
    generators = "PkgConfigDeps"

    def requirements(self):
        self.requires("lunasvg/3.5.0")
        if self.settings.os == "Linux":
            # AUI's stack traces on Linux; macOS uses the unwinder and Windows DbgHelp.
            self.requires("libbacktrace/cci.20240730")
